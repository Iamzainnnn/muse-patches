package luvztroy.muse

import app.morphe.patcher.PackageMetadata
import app.morphe.patcher.patch.*
import app.morphe.patcher.extensions.InstructionExtensions.addInstructions
import app.morphe.patcher.util.proxy.mutableTypes.MutableMethod
import app.morphe.patcher.util.proxy.mutableTypes.MutableMethod.Companion.toMutable
import app.morphe.patcher.util.proxy.mutableTypes.encodedValue.MutableEncodedValue.Companion.toMutable
import app.morphe.patcher.resource.ResourceType
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction30t
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction31c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21t
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.ReferenceInstruction
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction
import com.android.tools.smali.dexlib2.iface.reference.StringReference
import com.android.tools.smali.dexlib2.iface.value.StringEncodedValue
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference
import com.android.tools.smali.dexlib2.immutable.value.ImmutableStringEncodedValue
import org.w3c.dom.Element
import java.security.MessageDigest

private const val ORIGINAL = "com.facebook.aura"
private const val DEFAULT_PACKAGE = "com.facebook.aura.mcdebug"
private const val DEFAULT_APP_NAME = "Muse"
private val packageNameOption = stringOption(
    key = "packageName", default = DEFAULT_PACKAGE, title = "Package name",
    description = "Unique app ID, different from com.facebook.aura.",
    required = true,
    validator = { value -> value != null && value != ORIGINAL && value.length <= 160 &&
        Regex("[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z][a-zA-Z0-9_]*)+").matches(value) }
)
private val appNameOption = stringOption(
    key = "appName", default = DEFAULT_APP_NAME, title = "App name",
    description = "Name shown in the launcher and share menu.",
    required = true,
    validator = { value -> value != null && value.isNotBlank() && value.length <= 80 &&
        value == value.trim() && value.none { it.code < 32 || it.code == 127 } }
)
private val clonePackage get() = packageNameOption.value!!
private val cloneAppName get() = appNameOption.value!!
private const val ANDROID = "http://schemas.android.com/apk/res/android"
private val identityKeys by lazy {
    asset("identity-map.tsv").bufferedReader().useLines { lines ->
        lines.filter { it.isNotBlank() }.map { it.substringBefore('\t') }.toSet()
    }
}
private fun identity(value: String?): String? =
    if (value in identityKeys) clonePackage + value!!.removePrefix(ORIGINAL) else null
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


// 1.2.4 was a fresh Muse 18-only bundle: the 13-era patches (including
// Side-by-side clone) were gone, so validateMuse accepts only 18.
// 1.2.5 restores the clone for 18 (see cloneResources18/museClone18 below).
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

// 1.2.5 restores the Side-by-side clone for Muse 18 (was 13-only in
// 1.2.3, dropped in the 1.2.4 18-only rebuild). cloneResources + museClone
// are the 1.2.2 implementation verbatim, with the version pin moved to 18
// and only the steps that provably differ on 18 adapted:
// - identity-map.tsv gains 2 rows 18 adds: the 6th provider authority
//   com.facebook.aura.avatars and the 3rd custom permission
//   com.facebook.aura.permission.PARTNER_ACCESS (both must be renamed or
//   the clone collides with stock on install).
// - the string-field hard check is fields != 5 on 18 (13: 3): 4 fields
//   hold exact "com.facebook.aura" (HatchAppManagerRepositoryKt,
//   AuraSystemAccountKt, HatchUtilKt, NativeLoginCheckpointContinuationKt)
//   + 1 holds the PARTNER_ACCESS permission (PartnerAccess.PERMISSION).
// - the FV2/FV3/FV4 exclusion is the 18 trust classes (EJ8, ENl, ENm,
//   EO0, EO1, Gm5, I4t + surgery targets GmY, Gmv); none of them holds
//   an identity string on 18, so the exclusion is a no-op safeguard.
// - the share-label string id 0x7f120006 is confirmed on 18 (value
//   "Ask Muse"); resource names are stripped in the 18 APK so the id is
//   the ground truth, not a name.
// Dependency order (as in 1.2.2): validate -> clone -> MC Debug -> trust.
private fun Element.replaceIdentityAttributes() {
    for (i in 0 until attributes.length) {
        val attr = attributes.item(i)
        identity(attr.nodeValue)?.let { attr.nodeValue = it }
    }
}
private val cloneResources18 = resourcePatch {
    dependsOn(validateMuse)
    execute {
        requireInput18(packageMetadata)
        document("AndroidManifest.xml").use { doc ->
            val manifest = doc.documentElement
            if (manifest.getAttribute("package") != ORIGINAL) throw PatchException("Input is already renamed")
            val nodes = doc.getElementsByTagName("*")
            for (i in 0 until nodes.length) (nodes.item(i) as Element).replaceIdentityAttributes()
            manifest.setAttribute("package", clonePackage)

            manifest.removeAttributeNS(ANDROID, "requiredSplitTypes")
            manifest.removeAttributeNS(ANDROID, "splitTypes")
            manifest.setAttributeNS(ANDROID, "android:isSplitRequired", "false")
            val app = doc.getElementsByTagName("application").item(0) as Element
            app.setAttributeNS(ANDROID, "android:label", cloneAppName)
            app.removeAttributeNS(ANDROID, "requiredSplitTypes")
            app.removeAttributeNS(ANDROID, "splitTypes")
            app.setAttributeNS(ANDROID, "android:isSplitRequired", "false")
            val metadata = doc.getElementsByTagName("meta-data")
            for (i in metadata.length - 1 downTo 0) {
                val node = metadata.item(i) as Element
                val name = node.getAttributeNS(ANDROID, "name")
                if (name.startsWith("com.android.stamp.") || name.startsWith("com.android.vending.splits") || name == "com.android.vending.derived.apk.id") {
                    node.parentNode.removeChild(node)
                }
            }
        }
        var accountTypes = 0
        decode("res/xml").filter { it.endsWith(".xml") }.forEach { path ->
            document(path).use { doc ->
                val nodes = doc.getElementsByTagName("*")
                for (i in 0 until nodes.length) {
                    val e = nodes.item(i) as Element
                    if (e.getAttributeNS(ANDROID, "accountType") == "$ORIGINAL.accesslibrary") accountTypes++
                    e.replaceIdentityAttributes()
                }
            }
        }
        if (accountTypes != 1) throw PatchException("Expected one account-authenticator, got $accountTypes")
        var labels = 0
        decode("res/values*/strings.xml").forEach { path ->
            document(path).use { doc ->
                val strings = doc.getElementsByTagName("string")
                for (i in 0 until strings.length) {
                    val e = strings.item(i) as Element
                    if (resourceIds.getOrNull(ResourceType.STRING, e.getAttribute("name")) == 0x7f120006L) {
                        e.textContent = cloneAppName
                        labels++
                    }
                }
            }
        }
        if (labels == 0) throw PatchException("Share-target label resource 0x7f120006 not found")
        listOf("stamp-cert-sha256", "META-INF/code_transparency_signed.jwt",
            "assets/dexopt/baseline.prof", "assets/dexopt/baseline.profm").forEach { delete(it) }
        println("Updated account type and $labels labels.")
    }
}

val museClone18 = bytecodePatch(
    name = "Side-by-side clone",
    description = "Change package and app name; fix standalone install.",
    default = true
) {
    compatibleWith(museCompatibility18)
    packageNameOption()
    appNameOption()
    dependsOn(cloneResources18)
    execute {
        var strings = 0
        var fields = 0
        classDefForEach { cls ->
            if (cls.type !in setOf("LX/EJ8;", "LX/ENl;", "LX/ENm;", "LX/EO0;", "LX/EO1;", "LX/Gm5;", "LX/I4t;", "LX/GmY;", "LX/Gmv;")) {
                cls.fields.forEach { field ->
                    val value = (field.initialValue as? StringEncodedValue)?.value
                    identity(value)?.let { replacement ->
                        mutableClassDefBy(cls.type).fields.single { it.name == field.name && it.type == field.type }
                            .setInitialValue(ImmutableStringEncodedValue(replacement).toMutable())
                        fields++
                    }
                }
                cls.methods.forEach { m ->
                    m.implementation?.instructions?.forEachIndexed { index, instruction ->
                        val value = ((instruction as? ReferenceInstruction)?.reference as? StringReference)?.string
                        identity(value)?.let { replacement ->
                            val reg = (instruction as OneRegisterInstruction).registerA
                            val newRef = ImmutableStringReference(replacement)
                            val newInstruction = if (instruction.opcode == Opcode.CONST_STRING_JUMBO)
                                BuilderInstruction31c(Opcode.CONST_STRING_JUMBO, reg, newRef)
                            else BuilderInstruction21c(Opcode.CONST_STRING, reg, newRef)
                            method(cls.type, m.id()).implementation!!.replaceInstruction(index, newInstruction)
                            strings++
                        }
                    }
                }
            }
        }
        if (fields != 5 || strings == 0) throw PatchException("Unexpected identity occurrences: $strings strings, $fields fields")
        println("Changed $strings identity strings and $fields fields.")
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
    dependsOn(museClone18)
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
