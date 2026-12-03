package luvztroy.muse

import app.morphe.patcher.PackageMetadata
import app.morphe.patcher.patch.*
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.util.proxy.mutableTypes.MutableMethod
import app.morphe.patcher.util.proxy.mutableTypes.MutableMethod.Companion.toMutable
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction30t
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21t
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import java.security.MessageDigest

private const val ORIGINAL = "com.facebook.aura"
private object Assets
private fun asset(path: String) = Assets::class.java.classLoader!!.getResourceAsStream("muse/$path")
    ?: throw PatchException("Missing bundle resource: $path")
private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)
    .joinToString("") { "%02x".format(it.toInt() and 255) }
private fun Method.id() = name + "(" + parameterTypes.joinToString("") + ")" + returnType
private fun requireInput18(metadata: PackageMetadata) {
    if (metadata.packageName != ORIGINAL || metadata.versionName != "18.0.0.14.161" || metadata.versionCode != "1062301956") {
        throw PatchException("Requires original APK: com.facebook.aura 18.0.0.14.161 (1062301956).")
    }
}
private val museCompatibility18 = Compatibility(
    packageName = ORIGINAL, name = "Muse", apkFileType = ApkFileType.APK_REQUIRED,
    targets = listOf(AppTarget(version = "18.0.0.14.161", versionCode = 1062301956, minSdk = 29))
)
private fun BytecodePatchContext.method(type: String, id: String): MutableMethod =
    mutableClassDefBy(type).methods.singleOrNull { it.id() == id }
        ?: throw PatchException("Expected exactly one $type->$id; unsupported build")
private fun ref(instruction: Any): String? =
    ((instruction as? ReferenceInstruction)?.reference)?.toString()


// 1.2.4 is a fresh Muse 18-only bundle: the 13-era patches (including
// Side-by-side clone) are gone, so validateMuse accepts only 18.
private val validateMuse = bytecodePatch {
    execute {
        if (packageMetadata.versionCode != "1062301956") {
            throw PatchException(
                "Unsupported Muse version: ${packageMetadata.versionName} (${packageMetadata.versionCode})"
            )
        }
        requireInput18(packageMetadata)
        asset("guards-18.0.0.14.161.tsv").bufferedReader().useLines { lines ->
            lines.filter { it.isNotBlank() }.forEach { line ->
                val p = line.split('\t')
                val m = classDefBy(p[0]).methods.singleOrNull { it.id() == p[1] }
                    ?: throw PatchException("Missing method: ${p[0]}->${p[1]}")
                val impl = m.implementation ?: throw PatchException("Missing implementation: ${p[1]}")
                val ops = impl.instructions.toList()
                val hash = sha256(ops.joinToString("\n") { it.opcode.name.uppercase().replace('-', '_').replace('/', '_') }.toByteArray())
                if (impl.registerCount != p[2].toInt() || ops.size != p[3].toInt() || hash != p[4]) {
                    throw PatchException("Original-method fingerprint mismatch: ${p[0]}->${p[1]}; do not force this APK")
                }
            }
        }
    }
}

private fun BytecodePatchContext.replaceBodies(group: String) {
    val replacements = asset("$group.dex").buffered().use {
        DexBackedDexFile.fromInputStream(Opcodes.forApi(33), it)
    }
    replacements.classes.forEach { c ->
        val target = mutableClassDefBy(c.type)
        c.methods.forEach { replacement ->
            val old = target.methods.singleOrNull { it.id() == replacement.id() }
            if (old == null) {
                target.methods.add(replacement.toMutable())
            } else {
                val patched = ImmutableMethod(old.definingClass, old.name, old.parameters, old.returnType,
                    old.accessFlags, old.annotations, old.hiddenApiRestrictions, replacement.implementation).toMutable()
                target.methods.remove(old)
                target.methods.add(patched)
            }
        }
    }
}

// Enable MC Debug. HatchUtil.isInternalSettingsEnabled is byte-identical
// on 18 (guard hash 6c95edca…52fd21, 2 regs / 10 insns), so the same
// mcdebug.dex replacement applies.
val museMcDebug18 = bytecodePatch(
    name = "Enable MC Debug",
    description = "Enable internal settings.",
    default = true
) {
    compatibleWith(museCompatibility18)
    dependsOn(validateMuse)
    execute { replaceBodies("mcdebug") }
}

val museDebugLongPress18 = bytecodePatch(
    name = "Debug settings long-press",
    description = "Open Internal Settings by long-pressing the top-left menu button.",
    default = true
) {
    compatibleWith(museCompatibility18)
    dependsOn(museMcDebug18)
    extendWith("muse/longpress18.dex")
    execute {
        val menuButton = method("Lcom/facebook/aura/header/view/HatchHeaderLeadingButtonKt;",
            "HatchHeaderLeadingButton(Lcom/facebook/aura/header/view/HeaderLeadingButton;Lkotlin/jvm/functions/Function0;LX/3C2;ZLX/2d4;II)V")
        val menuImpl = menuButton.implementation!!
        val iconButtonCall = menuImpl.instructions.indices.singleOrNull { index ->
            ref(menuImpl.instructions[index])?.startsWith(
                "Lcom/facebook/aura/vds/compose/button/AuraElevatedButtonKt;->AuraElevatedIconButton-Xjqr6CI("
            ) == true
        } ?: throw PatchException("Side Panel icon-button call changed; unsupported build")
        // 18 registers verified by trace (same allocation as 13): v4 = button,
        // v11 = onClick, v3 = composer scope. Only the scope type changed (LX/2d4).
        menuButton.addInstructions(iconButtonCall, """
            invoke-static {v4, v11, v3}, Lcom/facebook/aura/settings/internal/mcdebug/SidePanelShortcutCallback;->maybeWrap(Lcom/facebook/aura/header/view/HeaderLeadingButton;Lkotlin/jvm/functions/Function0;LX/2d4;)Lkotlin/jvm/functions/Function0;
            move-result-object v11
        """.trimIndent())

        val elevatedSurface = method("Lcom/facebook/aura/vds/compose/button/AuraElevatedButtonKt;",
            "AuraElevatedIconSurface-7poYlZM(LX/2l9;Ljava/lang/String;Lkotlin/jvm/functions/Function0;LX/3C2;ZFLcom/facebook/aura/vds/compose/icons/AuraIconSize;LX/JTO;LX/3C2;ZLX/2d4;II)V")
        val surfaceImpl = elevatedSurface.implementation!!
        val surfaceCall = surfaceImpl.instructions.indices.singleOrNull { index ->
            ref(surfaceImpl.instructions[index])?.startsWith(
                "Lcom/facebook/aura/vds/compose/surface/AuraElevatedSurfaceKt;->auraElevatedSurface("
            ) == true
        } ?: throw PatchException("Elevated icon surface call changed; unsupported build")
        // 18 registers verified by trace (same allocation as 13): v12 = Modifier fed
        // to the surface, v15 = scratch copy of p2 (onClick), v6 = composer scope,
        // v11 = onClick fed to the surface. v15 is dead at this point on 18.
        elevatedSurface.addInstructions(surfaceCall, """
            move-object/from16 v15, p2
            invoke-static {v12, v15, v6}, Lcom/facebook/aura/settings/internal/mcdebug/SidePanelShortcutCallback;->maybeAttachLongPress(LX/3C2;Lkotlin/jvm/functions/Function0;LX/2d4;)LX/3C2;
            move-result-object v12
            invoke-static {v11, v15}, Lcom/facebook/aura/settings/internal/mcdebug/SidePanelShortcutCallback;->maybeKeepDefaultTap(Lkotlin/jvm/functions/Function0;Lkotlin/jvm/functions/Function0;)Lkotlin/jvm/functions/Function0;
            move-result-object v11
        """.trimIndent())
        println("Debug long-press added to the Side Panel menu; tap behavior remains delegated to the original callback.")
    }
}

val museJsonFlags18 = bytecodePatch(
    name = "Import/export Mobile Config overrides",
    description = "Copy the app's mc_overrides.json file in and out.",
    default = true
) {
    compatibleWith(museCompatibility18)
    dependsOn(museMcDebug18)
    extendWith("muse/jsonbridge.dex")
    extendWith("muse/jsonhooks18.dex")
    execute {
        // Fingerprint the two stock 18 methods being replaced (guards-18 rows).
        // Same hash algorithm as validateMuse: sha256 of opcode names, one per
        // line, uppercased with '-' and '/' mapped to '_'.
        listOf(
            Triple("Lcom/facebook/aura/settings/internal/mcdebug/AuraMCDebugScreenKt\$OptionsMenu\$1\$1\$1;",
                "invoke(Lcom/facebook/aura/vds/compose/contextmenu/AuraContextMenuItem;)V",
                Triple(5, 37, "e9aadc80ee945574e75dfdc1ebe0fc41e9dce972b893b11b2999895395fd049a")),
            Triple("Lcom/facebook/aura/settings/internal/mcdebug/AuraMCDebugScreenKt\$OptionsMenu\$1\$2;",
                "invoke(LX/2d4;I)LX/FPc;",
                Triple(61, 126, "3371b0f75a21e42e6a2401c5b444a58af50c2f78f94b0ad3aea5fa6d56fd9aed"))
        ).forEach { (type, id, expected) ->
            val m = classDefBy(type).methods.singleOrNull { it.id() == id }
                ?: throw PatchException("Missing method: $type->$id")
            val impl = m.implementation ?: throw PatchException("Missing implementation: $id")
            val ops = impl.instructions.toList()
            val hash = sha256(ops.joinToString("\n") { it.opcode.name.uppercase().replace('-', '_').replace('/', '_') }.toByteArray())
            if (impl.registerCount != expected.first || ops.size != expected.second || hash != expected.third) {
                throw PatchException("Original-method fingerprint mismatch: $type->$id; do not force this APK")
            }
        }
        replaceBodies("jsonhooks18")
    }
}

val museLocalTrust18 = bytecodePatch(
    name = "Local trust",
    description = "Relax local caller checks. Reduces caller protection.",
    default = true
) {
    compatibleWith(museCompatibility18)
    dependsOn(museMcDebug18)
    execute {
        replaceBodies("trust18")
        // CPz.ABD -> LX/GmY.ABP. Gate field moved: LX/CQ5;->A02 (static)
        // is now the instance field LX/Gmb;->A02, read once in ABP via
        // iget-object and tested by the very next instruction (IF_EQZ).
        // Verified unique in ABP on 18 (1 occurrence in the method).
        val cpz = method("LX/GmY;", "ABP(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;Ljava/util/Set;LX/Gnz;)Ljava/util/ArrayList;")
        val cpzIns = cpz.implementation!!.instructions
        val gate = cpzIns.indices.single { ref(cpzIns[it]) == "LX/Gmb;->A02:Ljava/lang/String;" } + 1
        val branch = cpzIns[gate] as? BuilderInstruction21t ?: throw PatchException("CPz precheck branch changed")
        if (branch.opcode != Opcode.IF_EQZ) throw PatchException("CPz branch is not IF_EQZ")
        cpz.implementation!!.replaceInstruction(gate, BuilderInstruction30t(Opcode.GOTO_32, branch.target))

        // CPy.A00 -> LX/Gmv.A00. The single LX/ENl;->A04 call
        // (invoke-static {v4, v5}, v4 = Context, v5 = package string)
        // becomes an own-package check, exactly as on 13. The original
        // move-result after the invoke then captures the equals() result.
        val cpy = mutableClassDefBy("LX/Gmv;").methods.single { m ->
            m.implementation?.instructions?.any { ref(it) == "LX/ENl;->A04(Landroid/content/Context;Ljava/lang/String;)Z" } == true
        }
        val cpyImpl = cpy.implementation!!
        val call = cpyImpl.instructions.indices.single { ref(cpyImpl.instructions[it]) == "LX/ENl;->A04(Landroid/content/Context;Ljava/lang/String;)Z" }
        val invoke = cpyImpl.instructions[call] as FiveRegisterInstruction
        val contextReg = invoke.registerC
        val packageReg = invoke.registerD

        cpy.addInstructions(call + 1, """
            invoke-virtual {v$contextReg}, Landroid/content/Context;->getPackageName()Ljava/lang/String;
            move-result-object v$contextReg
            invoke-virtual {v$contextReg, v$packageReg}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z
        """.trimIndent())
        cpyImpl.removeInstruction(call)

        // WhatsApp bypass. Class moved on 18: .../login/nativeflow/ ->
        // .../auth/login/nativeflow/. Both anchor refs are still unique
        // in the method (1x each): PackageItemInfo.packageName
        // (iget-object) and Context.getContentResolver().
        val wa = method("Lcom/facebook/aura/auth/login/nativeflow/NativeLoginAccountResolver;",
            "readWhatsAppAccount(Landroid/content/Context;)Lcom/facebook/aura/auth/login/nativeflow/NativeLoginSsoAccount;")
        val wi = wa.implementation!!
        val owner = wi.instructions.indices.single { ref(wi.instructions[it]) == "Landroid/content/pm/PackageItemInfo;->packageName:Ljava/lang/String;" }
        val query = wi.instructions.indices.single { ref(wi.instructions[it]) == "Landroid/content/Context;->getContentResolver()Landroid/content/ContentResolver;" }
        val target = wi.newLabelForIndex(query)

        wi.replaceInstruction(owner, BuilderInstruction30t(Opcode.GOTO_32, target))
        println("Local trust applied; server checks unchanged.")
    }
}
