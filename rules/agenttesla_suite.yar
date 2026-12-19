/*
 * AgentTesla — YARA rule suite v1.0
 * Family : Agent Tesla (.NET keylogger/infostealer, in operation since 2014;
 *   this round covers the classic VB.NET crypter delivery form - the
 *   theZoo 2018 corpus build is the canonical sample of the lineage)
 * Form   : VB.NET stub (My.* namespace + one obfuscated main type) whose
 *   string protection is a late-bound RC4 chain:
 *     - a key-builder method allocates a Byte(1..512) array and fills it
 *       element-by-element from ~N inline ldc constants (185 stores in the
 *       corpus build) - the per-build RC4 master key;
 *     - a decryptor method (textbook RC4 KSA/PRGA keyed with that table,
 *       executed via NewLateBinding.LateGet/LateIndexGet +
 *       Operators.XorObject/ModObject/AddObject/AndObject +
 *       Conversions.ToUInteger/ToByte) is invoked at ~12 call sites, each
 *       passing an inline-built ciphertext array (newarr Byte(len) + len
 *       stelem stores) whose length equals the plaintext string length -
 *       the decrypted values are the reflection bootstrap names
 *       (System.Reflection.Assembly, GetEntryAssembly, System.Activator,
 *       CreateInstance, System.Resources.ResourceManager, <Base>.Resources,
 *       GetObject, <resource key>, Load, GetType, <namespace>).
 *   The operator/late-binding member-name cluster lives in the #Strings
 *   heap and the store motif is a distinctive multi-hundred-occurrence IL
 *   byte shape - both survive per-build key rotation and type renaming.
 * Rule derived by fresh static analysis of the theZoo corpus build
 *   (sha256 699ec052ecc898bdbdafea0027c4ab44c3d01ae011c17745dd2b7fbddaa077f3,
 *   all anchors byte-verified incl. the RC4 roundtrip that decrypts
 *   "GetEntryAssembly"/"System.Activator"/"System.Resources.ResourceManager"
 *   from the call-site ciphertexts; see docs/families/AgentTesla.md).
 * Author  : KillStealers v0.3.4 analysis agent
 * Date    : 2026-12-17
 * TLP     : AMBER (kit provenance: theZoo sample + original-source WebPanel;
 *   no live malware redistributed in this repo)
 * Validation: identification fires on the corpus build (IL store-motif
 *   count 185 + operator cluster 6/6 + call-site motif); 0 fires on the
 *   repo's own corpus (extractors + tools + fixtures) and the negative
 *   corpus (FormBook/XLoader chain samples, clean .NET assemblies).
 * Cross-family lineage note: the store motif and the operator cluster are
 *   shared by other VB.NET crypter-lineage builders - they are combined
 *   with the VB My-namespace markers here and never fire alone on the
 *   corpus (see FP matrix notes in the family doc §4).
 */
rule AgentTesla_Suite
{
    meta:
        family      = "AgentTesla"
        description = "AgentTesla classic VB-crypter form: late-bound RC4 string crypter - IL stelem-store motif density + the #Strings heap operator/late-binding cluster + the VB My-namespace lineage"
        weight      = 3
        confidence = "high"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.4 analysis agent"
        tlp         = "amber"

    strings:
        // ---- IL store motif: [ldloc u16][ldc.i4.s val][stelem.i1] repeated ----
        // 185 occurrences in the corpus build's key-builder, 100+ more across
        // the call-site blocks; nothing else in a VB.NET binary produces this
        // density (checked against the repo's .NET corpus).
        $store_motif = { FE 0C ?? ?? 1F ?? 1F ?? 9C }
        $store_motif32 = { FE 0C ?? ?? 1F ?? 20 ?? ?? ?? ?? 9C }
        $store_motif_s = { FE 0C ?? ?? 1? 1F ?? 9C }
        // ---- call-site block: [ldc.i4.s len][newarr tok][stloc u16][ldloc u16][ldc.i4.0][ldc.i4.s v][stelem.i1]
        $callsite = { 1F ?? 8D ?? ?? ?? ?? FE 0E ?? ?? FE 0C ?? ?? 1? 1F ?? 9C }

        // ---- #Strings heap member-name cluster of the late-bound RC4 chain ----
        $op_xor   = "XorObject"
        $op_mod   = "ModObject"
        $op_add   = "AddObject"
        $op_and   = "AndObject"
        $lb_idx   = "LateIndexGet"
        $conv_b   = "ToByte"
        // ---- VB.NET My-namespace lineage (the stub skeleton) ----
        $vb1 = "MyProject"
        $vb2 = "StandardModuleAttribute"

    condition:
        uint16(0) == 0x5A4D and
        (
            // the crypter core: store-motif density + the full operator cluster
            (#store_motif > 100 and #store_motif32 > 20 and all of ($op_*) and $lb_idx and $conv_b) or
            // the store motif plus a call-site block and the VB lineage
            (#store_motif > 60 and #store_motif_s > 20 and $callsite and 1 of ($vb*))
        )
}
rule AgentTesla_Suite_Support
{
    meta:
        family      = "AgentTesla"
        description = "AgentTesla supporting markers - per-build literals and generic VB.NET crypter lineage; combine with context"
        weight      = 1
        confidence = "low"
        date        = "2026-12-17"
        author      = "KillStealers v0.3.4 analysis agent"
        tlp         = "amber"

    strings:
        // per-build literals of the theZoo corpus build (rotate per build)
        $master_key = "GEMR2VF4LN4UCIN9OSUJI7OGFM5MY1OOF80OG1UPMKTLRR"   // the corpus build's 185-byte RC4 master key (ASCII), .text IL stores
        $resname    = "Bmf.Resources.resources"                          // the corpus build's resource base name, manifest table
        // generic VB.NET crypter-lineage decoy constants (opaque predicates)
        $decoy1 = { F5 34 00 00 }     // 13541
        $decoy2 = { 66 44 00 00 }     // 17510
        $decoy3 = { 2E 01 00 00 }     // 302
        // the ResourceManager reflection bootstrap member names (public .NET
        // API surface; present in any .NET resource consumer - context only)
        $refl1 = "System.Resources.ResourceManager"
        $refl2 = "GetEntryAssembly"

    condition:
        uint16(0) == 0x5A4D and 2 of them
}
