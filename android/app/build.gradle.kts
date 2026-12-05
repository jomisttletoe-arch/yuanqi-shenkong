import java.awt.AlphaComposite
import java.awt.RenderingHints
import java.awt.geom.Ellipse2D
import java.awt.image.BufferedImage
import java.io.ByteArrayInputStream
import java.util.Base64
import javax.imageio.ImageIO

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "dev.yuanqi.app"
    compileSdk = 34

    defaultConfig {
        applicationId = "dev.yuanqi.app"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "0.1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    buildFeatures {
        viewBinding = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.appcompat:appcompat:1.7.0")
}

// ---------------------------------------------------------------------------
// Launcher icons are generated, not committed. The master logo is stored
// as text in ../../assets/logo.png.b64 (616x616 PNG, base64) so the whole
// source tree stays UTF-8; this task decodes it and renders the launcher,
// round, adaptive-foreground, and in-app images into src/main/res before
// resource processing. The generated PNGs are gitignored. The same set is
// produced for desktop/packaging by tools/generate_icons.py.
val logoSource = layout.projectDirectory.file("../../assets/logo.png.b64")
val resDir = layout.projectDirectory.dir("src/main/res")
val mipmapSizes = linkedMapOf(
    "mipmap-mdpi" to 48,
    "mipmap-hdpi" to 72,
    "mipmap-xhdpi" to 96,
    "mipmap-xxhdpi" to 144,
    "mipmap-xxxhdpi" to 192
)

val generateLauncherIcons by tasks.registering {
    description = "Generate launcher/round/adaptive/in-app icons from assets/logo.png.b64"
    inputs.file(logoSource)
    outputs.files(
        mipmapSizes.keys.flatMap { folder ->
            listOf(
                resDir.file("$folder/ic_launcher.png"),
                resDir.file("$folder/ic_launcher_round.png")
            )
        } + listOf(
            resDir.file("drawable-nodpi/logo.png"),
            resDir.file("drawable-nodpi/ic_launcher_foreground.png")
        )
    )
    doLast {
        val png = Base64.getMimeDecoder().decode(logoSource.asFile.readText())
        val master = ImageIO.read(ByteArrayInputStream(png))
            ?: error("cannot decode logo PNG from ${logoSource.asFile}")

        // Program icons (launcher/round) are the logo on a white
        // background; the in-app logo stays transparent.
        fun scaled(size: Int, type: Int, whiteBackground: Boolean = false): BufferedImage {
            val img = BufferedImage(size, size, type)
            val g = img.createGraphics()
            if (whiteBackground) {
                g.color = java.awt.Color.WHITE
                g.fillRect(0, 0, size, size)
            }
            g.setRenderingHint(
                RenderingHints.KEY_INTERPOLATION,
                RenderingHints.VALUE_INTERPOLATION_BILINEAR
            )
            g.drawImage(master, 0, 0, size, size, null)
            g.dispose()
            return img
        }

        fun write(img: BufferedImage, relative: String) {
            val out = resDir.file(relative).asFile
            out.parentFile.mkdirs()
            check(ImageIO.write(img, "png", out)) { "cannot write $out" }
        }

        for ((folder, size) in mipmapSizes) {
            write(scaled(size, BufferedImage.TYPE_INT_ARGB, whiteBackground = true), "$folder/ic_launcher.png")
            val round = scaled(size, BufferedImage.TYPE_INT_ARGB, whiteBackground = true)
            val g = round.createGraphics()
            g.composite = AlphaComposite.DstIn
            g.fill(Ellipse2D.Float(0f, 0f, size.toFloat(), size.toFloat()))
            g.dispose()
            write(round, "$folder/ic_launcher_round.png")
        }
        // In-app branding image.
        write(scaled(256, BufferedImage.TYPE_INT_ARGB), "drawable-nodpi/logo.png")
        // Adaptive-icon foreground: logo at 340x340 centred on a
        // transparent 432x432 canvas; the adaptive background
        // colour is white (ic_launcher_background), so the
        // composed icon is logo-on-white.
        val foreground = BufferedImage(432, 432, BufferedImage.TYPE_INT_ARGB)
        val g = foreground.createGraphics()
        g.setRenderingHint(
            RenderingHints.KEY_INTERPOLATION,
            RenderingHints.VALUE_INTERPOLATION_BILINEAR
        )
        g.drawImage(master, 46, 46, 340, 340, null)
        g.dispose()
        write(foreground, "drawable-nodpi/ic_launcher_foreground.png")
    }
}

// ---------------------------------------------------------------------------
// Animated in-app logo, same route: the master is tracked as text in
// ../../assets/logo-anim.gif.b64 (1000x1000 transparent GIF, base64) and
// decoded into res/raw/logo_anim.gif before resource processing. The
// generated GIF is gitignored. Only the in-app logo areas play it
// (AnimatedLogo.kt); the launcher/round/adaptive program icons above
// stay static.
val animatedLogoSource = layout.projectDirectory.file("../../assets/logo-anim.gif.b64")

val generateAnimatedLogo by tasks.registering {
    description = "Decode assets/logo-anim.gif.b64 into res/raw/logo_anim.gif"
    inputs.file(animatedLogoSource)
    outputs.file(resDir.file("raw/logo_anim.gif"))
    doLast {
        val gif = Base64.getMimeDecoder().decode(animatedLogoSource.asFile.readText())
        check(gif.size > 6 && gif.decodeToString(0, 4) == "GIF8") {
            "decoded animated logo is not a GIF: ${animatedLogoSource.asFile}"
        }
        val out = resDir.file("raw/logo_anim.gif").asFile
        out.parentFile.mkdirs()
        out.writeBytes(gif)
    }
}

tasks.named("preBuild") { dependsOn(generateLauncherIcons, generateAnimatedLogo) }
tasks.matching {
    (it.name.startsWith("merge") || it.name.startsWith("process")) &&
        it.name.endsWith("Resources")
}.configureEach { dependsOn(generateLauncherIcons, generateAnimatedLogo) }
