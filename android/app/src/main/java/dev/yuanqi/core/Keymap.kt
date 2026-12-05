// 元启深空 (yuanqi-shenkong) — Android client: key mapping for desktop input.
//
// Original code written for this project. The desktop protocol carries
// the `key` field of a key event platform-flavoured on purpose (see
// protocol.rs): an X11 keysym on Linux, a Windows virtual-key code on
// Windows. This table maps Android key codes to both, so the viewer can
// send keys the remote side understands. The remote OS is picked in the
// desktop UI (X11 / Windows toggle); keys with no mapping on the chosen
// platform are dropped, never guessed.
//
// The constants below are the Android KeyEvent key-code values, written
// out as plain ints so this file stays free of Android imports and
// compiles on a plain JVM.

package dev.yuanqi.core

object Keymap {

    // Android KeyEvent key codes (values from android.view.KeyEvent).
    const val KEYCODE_0 = 7
    const val KEYCODE_1 = 8
    const val KEYCODE_2 = 9
    const val KEYCODE_3 = 10
    const val KEYCODE_4 = 11
    const val KEYCODE_5 = 12
    const val KEYCODE_6 = 13
    const val KEYCODE_7 = 14
    const val KEYCODE_8 = 15
    const val KEYCODE_9 = 16
    const val KEYCODE_A = 29
    const val KEYCODE_B = 30
    const val KEYCODE_C = 31
    const val KEYCODE_D = 32
    const val KEYCODE_E = 33
    const val KEYCODE_F = 34
    const val KEYCODE_G = 35
    const val KEYCODE_H = 36
    const val KEYCODE_I = 37
    const val KEYCODE_J = 38
    const val KEYCODE_K = 39
    const val KEYCODE_L = 40
    const val KEYCODE_M = 41
    const val KEYCODE_N = 42
    const val KEYCODE_O = 43
    const val KEYCODE_P = 44
    const val KEYCODE_Q = 45
    const val KEYCODE_R = 46
    const val KEYCODE_S = 47
    const val KEYCODE_T = 48
    const val KEYCODE_U = 49
    const val KEYCODE_V = 50
    const val KEYCODE_W = 51
    const val KEYCODE_X = 52
    const val KEYCODE_Y = 53
    const val KEYCODE_Z = 54
    const val KEYCODE_SPACE = 62
    const val KEYCODE_ENTER = 66
    const val KEYCODE_DEL = 67
    const val KEYCODE_TAB = 61
    const val KEYCODE_ESCAPE = 111
    const val KEYCODE_DPAD_UP = 19
    const val KEYCODE_DPAD_DOWN = 20
    const val KEYCODE_DPAD_LEFT = 21
    const val KEYCODE_DPAD_RIGHT = 22
    const val KEYCODE_F1 = 131
    const val KEYCODE_F2 = 132
    const val KEYCODE_F3 = 133
    const val KEYCODE_F4 = 134
    const val KEYCODE_F5 = 135
    const val KEYCODE_F6 = 136
    const val KEYCODE_F7 = 137
    const val KEYCODE_F8 = 138
    const val KEYCODE_F9 = 139
    const val KEYCODE_F10 = 140
    const val KEYCODE_F11 = 141
    const val KEYCODE_F12 = 142

    // X11 keysyms.
    private const val XK_RETURN = 0xff0d
    private const val XK_ESCAPE = 0xff1b
    private const val XK_BACKSPACE = 0xff08
    private const val XK_TAB = 0xff09
    private const val XK_LEFT = 0xff51
    private const val XK_UP = 0xff52
    private const val XK_RIGHT = 0xff53
    private const val XK_DOWN = 0xff54
    private const val XK_F1 = 0xffbe
    private const val XK_SPACE = 0x20

    // Windows virtual-key codes.
    private const val VK_RETURN = 0x0d
    private const val VK_ESCAPE = 0x1b
    private const val VK_BACK = 0x08
    private const val VK_TAB = 0x09
    private const val VK_LEFT = 0x25
    private const val VK_UP = 0x26
    private const val VK_RIGHT = 0x27
    private const val VK_DOWN = 0x28
    private const val VK_SPACE = 0x20
    private const val VK_F1 = 0x70

    /** Android key code -> X11 keysym, or null when there is no mapping. */
    fun toKeysym(androidKeyCode: Int): Int? {
        when (androidKeyCode) {
            KEYCODE_ENTER -> return XK_RETURN
            KEYCODE_ESCAPE -> return XK_ESCAPE
            KEYCODE_DEL -> return XK_BACKSPACE
            KEYCODE_TAB -> return XK_TAB
            KEYCODE_SPACE -> return XK_SPACE
            KEYCODE_DPAD_LEFT -> return XK_LEFT
            KEYCODE_DPAD_UP -> return XK_UP
            KEYCODE_DPAD_RIGHT -> return XK_RIGHT
            KEYCODE_DPAD_DOWN -> return XK_DOWN
            KEYCODE_F1 -> return XK_F1
            KEYCODE_F2 -> return XK_F1 + 1
            KEYCODE_F3 -> return XK_F1 + 2
            KEYCODE_F4 -> return XK_F1 + 3
            KEYCODE_F5 -> return XK_F1 + 4
            KEYCODE_F6 -> return XK_F1 + 5
            KEYCODE_F7 -> return XK_F1 + 6
            KEYCODE_F8 -> return XK_F1 + 7
            KEYCODE_F9 -> return XK_F1 + 8
            KEYCODE_F10 -> return XK_F1 + 9
            KEYCODE_F11 -> return XK_F1 + 10
            KEYCODE_F12 -> return XK_F1 + 11
        }
        // Letters: keysym 'a' (0x61) .. 'z' (0x7a).
        if (androidKeyCode in KEYCODE_A..KEYCODE_Z) {
            return 0x61 + (androidKeyCode - KEYCODE_A)
        }
        // Digits: keysym '0' (0x30) .. '9' (0x39).
        if (androidKeyCode in KEYCODE_0..KEYCODE_9) {
            return 0x30 + (androidKeyCode - KEYCODE_0)
        }
        return null
    }

    /** Android key code -> Windows virtual-key code, or null when there is no mapping. */
    fun toVirtualKey(androidKeyCode: Int): Int? {
        when (androidKeyCode) {
            KEYCODE_ENTER -> return VK_RETURN
            KEYCODE_ESCAPE -> return VK_ESCAPE
            KEYCODE_DEL -> return VK_BACK
            KEYCODE_TAB -> return VK_TAB
            KEYCODE_SPACE -> return VK_SPACE
            KEYCODE_DPAD_LEFT -> return VK_LEFT
            KEYCODE_DPAD_UP -> return VK_UP
            KEYCODE_DPAD_RIGHT -> return VK_RIGHT
            KEYCODE_DPAD_DOWN -> return VK_DOWN
            KEYCODE_F1 -> return VK_F1
            KEYCODE_F2 -> return VK_F1 + 1
            KEYCODE_F3 -> return VK_F1 + 2
            KEYCODE_F4 -> return VK_F1 + 3
            KEYCODE_F5 -> return VK_F1 + 4
            KEYCODE_F6 -> return VK_F1 + 5
            KEYCODE_F7 -> return VK_F1 + 6
            KEYCODE_F8 -> return VK_F1 + 7
            KEYCODE_F9 -> return VK_F1 + 8
            KEYCODE_F10 -> return VK_F1 + 9
            KEYCODE_F11 -> return VK_F1 + 10
            KEYCODE_F12 -> return VK_F1 + 11
        }
        // Letters: VK 'A' (0x41) .. 'Z' (0x5a).
        if (androidKeyCode in KEYCODE_A..KEYCODE_Z) {
            return 0x41 + (androidKeyCode - KEYCODE_A)
        }
        // Digits: VK '0' (0x30) .. '9' (0x39).
        if (androidKeyCode in KEYCODE_0..KEYCODE_9) {
            return 0x30 + (androidKeyCode - KEYCODE_0)
        }
        return null
    }

    // Modifier keys (platform codes, for toolbar combos).
    const val XK_SHIFT = 0xffe1
    const val XK_CONTROL = 0xffe3
    const val XK_ALT = 0xffea
    const val VK_SHIFT = 0x10
    const val VK_CONTROL = 0x11
    const val VK_MENU = 0x12

    fun shiftKey(windows: Boolean): Int = if (windows) VK_SHIFT else XK_SHIFT
    fun controlKey(windows: Boolean): Int = if (windows) VK_CONTROL else XK_CONTROL
    fun altKey(windows: Boolean): Int = if (windows) VK_MENU else XK_ALT

    /**
     * One typed character -> (key, pressed) event list in the
     * remote platform's codes, Shift wrapped where the character
     * needs it (uppercase, shifted punctuation). US layout.
     * Empty list = no mapping (dropped, never guessed). The old
     * sender dropped punctuation entirely and sent uppercase as
     * lowercase.
     */
    fun charToKeyEvents(ch: Char, windows: Boolean): List<IntArray> {
        val base: Int
        val shifted: Boolean
        when {
            ch in 'a'..'z' -> { base = letterKey(ch, windows); shifted = false }
            ch in 'A'..'Z' -> { base = letterKey(ch.lowercaseChar(), windows); shifted = true }
            ch in '0'..'9' -> { base = digitKey(ch); shifted = false }
            ch == ' ' -> { base = if (windows) VK_SPACE else XK_SPACE; shifted = false }
            ch == '\n' -> { base = if (windows) VK_RETURN else XK_RETURN; shifted = false }
            ch == '\t' -> { base = if (windows) VK_TAB else XK_TAB; shifted = false }
            else -> {
                val punct = PUNCT[ch] ?: return emptyList()
                base = if (windows) punct.second else punct.first
                shifted = punct.third
            }
        }
        return if (shifted) {
            listOf(
                intArrayOf(shiftKey(windows), 1),
                intArrayOf(base, 1),
                intArrayOf(base, 0),
                intArrayOf(shiftKey(windows), 0)
            )
        } else {
            listOf(intArrayOf(base, 1), intArrayOf(base, 0))
        }
    }

    private fun letterKey(lower: Char, windows: Boolean): Int =
        if (windows) 0x41 + (lower - 'a') else 0x61 + (lower - 'a')

    private fun digitKey(ch: Char): Int = 0x30 + (ch - '0')

    // char -> (X11 keysym, Windows VK, needs Shift). X11 keysyms
    // for printable ASCII are the ASCII codes themselves.
    private val PUNCT: Map<Char, Triple<Int, Int, Boolean>> = mapOf(
        '-' to Triple(0x2d, 0xbd, false), '_' to Triple(0x5f, 0xbd, true),
        '=' to Triple(0x3d, 0xbb, false), '+' to Triple(0x2b, 0xbb, true),
        '[' to Triple(0x5b, 0xdb, false), '{' to Triple(0x7b, 0xdb, true),
        ']' to Triple(0x5d, 0xdd, false), '}' to Triple(0x7d, 0xdd, true),
        '\\' to Triple(0x5c, 0xdc, false), '|' to Triple(0x7c, 0xdc, true),
        ';' to Triple(0x3b, 0xba, false), ':' to Triple(0x3a, 0xba, true),
        '\'' to Triple(0x27, 0xde, false), '"' to Triple(0x22, 0xde, true),
        ',' to Triple(0x2c, 0xbc, false), '<' to Triple(0x3c, 0xbc, true),
        '.' to Triple(0x2e, 0xbe, false), '>' to Triple(0x3e, 0xbe, true),
        '/' to Triple(0x2f, 0xbf, false), '?' to Triple(0x3f, 0xbf, true),
        '`' to Triple(0x60, 0xc0, false), '~' to Triple(0x7e, 0xc0, true),
        '!' to Triple(0x21, 0x31, true), '@' to Triple(0x40, 0x32, true),
        '#' to Triple(0x23, 0x33, true), '$' to Triple(0x24, 0x34, true),
        '%' to Triple(0x25, 0x35, true), '^' to Triple(0x5e, 0x36, true),
        '&' to Triple(0x26, 0x37, true), '*' to Triple(0x2a, 0x38, true),
        '(' to Triple(0x28, 0x39, true), ')' to Triple(0x29, 0x30, true)
    )
}
