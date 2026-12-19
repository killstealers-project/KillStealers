//go:build libyara

// Package yara: in-process libyara backend via CGo.
//
// Build with:   go build -tags libyara
// Requires:     libyara headers + library reachable via pkg-config
//
//	(libyara-dev on Debian/Ubuntu, vcpkg yara on Windows,
//	brew yara on macOS).
//
// One YR_COMPILER per rules file, one scan per file: identical isolation
// semantics to the CLI engine, so a compile error in one suite never
// kills the stage and matches attribute to suite files.
package yara

/*
#cgo pkg-config: yara
#include <stdlib.h>
#include <yara.h>

// Accessor helpers: DECLARE_REFERENCE fields are anonymous unions that
// cgo does not flatten, so they are reached through these shims.
static const char* ks_rule_identifier(YR_RULE* r) { return r->identifier; }
// Walks the NUL-separated tag run; returns the tag at idx or NULL.
static const char* ks_tag_at(YR_RULE* r, int idx) {
  const char* p = r->tags;
  if (p == NULL) return NULL;
  for (int i = 0; i < idx && *p != '\0'; i++) p += strlen(p) + 1;
  return *p == '\0' ? NULL : p;
}
static const char* ks_rule_tags(YR_RULE* r)      { return r->tags; }
static YR_META*   ks_rule_metas(YR_RULE* r)      { return r->metas; }
static const char* ks_meta_identifier(YR_META* m) { return m->identifier; }
static const char* ks_meta_string(YR_META* m)    { return m->string; }
static int32_t    ks_meta_type(YR_META* m)        { return m->type; }
static int64_t    ks_meta_integer(YR_META* m)     { return m->integer; }
static int32_t    ks_meta_flags(YR_META* m)       { return m->flags; }
static int32_t    ks_rule_flags(YR_RULE* r)       { return r->flags; }

// YARA 4.5 scan callback: (YR_SCAN_CONTEXT* ctx, int message, void* message_data, void* user_data)
extern int ks_yara_callback(void* scan_context, int message, void* message_data, void* user_data);
*/
import "C"

import (
	"fmt"
	"os"
	"sync"
	"unsafe"
)

var initOnce sync.Once
var initErr error

// LibEngine is the in-process libyara engine.
type LibEngine struct{}

// NewLibEngine initializes libyara (idempotent).
func NewLibEngine() (*LibEngine, error) {
	initOnce.Do(func() {
		rc := C.yr_initialize()
		if rc != C.ERROR_SUCCESS {
			initErr = fmt.Errorf("yr_initialize failed: %d", int(rc))
		}
	})
	if initErr != nil {
		return nil, initErr
	}
	return &LibEngine{}, nil
}

// Name implements Engine.
func (e *LibEngine) Name() string { return "libyara" }

//export ks_yara_callback
func ks_yara_callback(scanContext unsafe.Pointer, message C.int, messageData unsafe.Pointer, userData unsafe.Pointer) C.int {
	_ = scanContext
	col := (*collector)(userData)
	switch int(message) {
	case C.CALLBACK_MSG_RULE_MATCHING:
		rule := (*C.YR_RULE)(messageData)
		if rule != nil && (C.ks_rule_flags(rule)&C.RULE_FLAGS_PRIVATE) == 0 {
			col.rules = append(col.rules, unsafe.Pointer(rule))
		}
	}
	return C.CALLBACK_CONTINUE
}

// collector accumulates matched YR_RULE pointers for one scan.
type collector struct {
	rules []unsafe.Pointer
}

// ScanFile implements Engine.
func (e *LibEngine) ScanFile(target string, rules RuleFile) ScanResult {
	res := ScanResult{RuleFile: rules}

	var compiler *C.YR_COMPILER
	if rc := C.yr_compiler_create(&compiler); rc != C.ERROR_SUCCESS {
		res.ScanError = fmt.Sprintf("yr_compiler_create failed: %d", int(rc))
		return res
	}
	defer C.yr_compiler_destroy(compiler)

	f, err := os.Open(rules.Path)
	if err != nil {
		res.ScanError = err.Error()
		return res
	}
	defer f.Close()

	ns := C.CString("default")
	defer C.free(unsafe.Pointer(ns))
	fname := C.CString(shortName(rules.Path))
	defer C.free(unsafe.Pointer(fname))

	if rc := C.yr_compiler_add_fd(compiler, C.int(f.Fd()), ns, fname); rc != C.ERROR_SUCCESS {
		res.CompileError = shortName(rules.Path) + ": " + compilerErrorMessage(compiler, rc)
		return res
	}

	var yr *C.YR_RULES
	if rc := C.yr_compiler_get_rules(compiler, &yr); rc != C.ERROR_SUCCESS {
		res.ScanError = fmt.Sprintf("yr_compiler_get_rules failed: %d", int(rc))
		return res
	}
	defer C.yr_rules_destroy(yr)

	col := &collector{}
	ctarget := C.CString(target)
	defer C.free(unsafe.Pointer(ctarget))

	rc := C.yr_rules_scan_file(yr, ctarget, 0,
		C.YR_CALLBACK_FUNC(C.ks_yara_callback),
		unsafe.Pointer(col), C.int(int(scanTimeout.Seconds())))
	if rc != C.ERROR_SUCCESS {
		if rc == C.ERROR_SCAN_TIMEOUT {
			res.ScanError = "yara scan timed out"
		} else {
			res.ScanError = fmt.Sprintf("yr_rules_scan_file failed: %d", int(rc))
		}
		return res
	}

	for _, rp := range col.rules {
		r := (*C.YR_RULE)(rp)
		m := Match{Rule: C.GoString(C.ks_rule_identifier(r))}
		m.Tags = ruleTags(r)
		m.Metas = ruleMetas(r)
		res.Matches = append(res.Matches, m)
	}
	return res
}

// shortName gives the basename for error messages.
func shortName(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' || path[i] == '\\' {
			return path[i+1:]
		}
	}
	return path
}

func compilerErrorMessage(c *C.YR_COMPILER, rc C.int) string {
	buf := make([]byte, 1024)
	C.yr_compiler_get_error_message(c, (*C.char)(unsafe.Pointer(&buf[0])), C.int(len(buf)))
	msg := cString(buf)
	if msg == "" {
		return fmt.Sprintf("compiler error code %d", int(rc))
	}
	return msg
}

// ruleTags walks the NUL-separated tag run of a rule (via the C helper,
// which keeps all pointer arithmetic in C and vet-clean).
func ruleTags(r *C.YR_RULE) []string {
	var out []string
	for i := 0; i < 64; i++ {
		cs := C.ks_tag_at(r, C.int(i))
		if cs == nil {
			break
		}
		out = append(out, C.GoString(cs))
	}
	return out
}

// ruleMetas walks the YR_META array of a rule (terminated via the
// META_FLAGS_LAST_IN_RULE flag).
func ruleMetas(r *C.YR_RULE) []Meta {
	var out []Meta
	m := C.ks_rule_metas(r)
	for i := 0; i < 512 && m != nil; i++ {
		id := C.GoString(C.ks_meta_identifier(m))
		switch int(C.ks_meta_type(m)) {
		case C.META_TYPE_INTEGER:
			out = append(out, Meta{Key: id, Value: fmt.Sprintf("%d", C.ks_meta_integer(m)), Int: int64(C.ks_meta_integer(m)), IsInt: true})
		case C.META_TYPE_STRING:
			out = append(out, Meta{Key: id, Value: C.GoString(C.ks_meta_string(m))})
		case C.META_TYPE_BOOLEAN:
			v := "false"
			if C.ks_meta_integer(m) != 0 {
				v = "true"
			}
			out = append(out, Meta{Key: id, Value: v})
		}
		if (C.ks_meta_flags(m) & C.META_FLAGS_LAST_IN_RULE) != 0 {
			break
		}
		m = (*C.YR_META)(unsafe.Pointer(uintptr(unsafe.Pointer(m)) + C.sizeof_YR_META))
	}
	return out
}

func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
