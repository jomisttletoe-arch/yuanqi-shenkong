// 元启深空 (yuanqi-shenkong) — Android client: key mapping for desktop input.
//
// Original code written for this project. The desktop protocol carries
// X11 keysyms only, on every remote platform: the Linux client injects
// them as-is and the Windows client maps keysyms to virtual-key codes
// itself (keysym_to_vk in the Rust core). Sending Windows VK codes from
// here would be double-mapped (or dropped), so there is deliberately
// no Windows keymap option. Keys with no mapping are dropped, never
// guessed.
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

    // Modifier keysyms (for toolbar combos).
    const val XK_SHIFT = 0xffe1
    const val XK_CONTROL = 0xffe3
    const val XK_ALT = 0xffe9

    fun shiftKey(): Int = XK_SHIFT
    fun controlKey(): Int = XK_CONTROL
    fun altKey(): Int = XK_ALT

    /**
     * One typed character -> (keysym, pressed) event list, Shift
     * wrapped where the character needs it (uppercase, shifted
     * punctuation sends the unshifted base key with Shift). US layout.
     * Empty list = no mapping (dropped, never guessed). The old
     * sender dropped punctuation entirely and sent uppercase as
     * lowercase.
     */
    fun charToKeyEvents(ch: Char): List<IntArray> {
        val base: Int
        val shifted: Boolean
        when {
            ch in 'a'..'z' -> { base = letterKey(ch); shifted = false }
            ch in 'A'..'Z' -> { base = letterKey(ch.lowercaseChar()); shifted = true }
            ch in '0'..'9' -> { base = digitKey(ch); shifted = false }
            ch == ' ' -> { base = XK_SPACE; shifted = false }
            ch == '\n' || ch == '\r' -> { base = XK_RETURN; shifted = false }
            ch == '\t' -> { base = XK_TAB; shifted = false }
            else -> {
                val punct = PUNCT[ch] ?: return emptyList()
                base = punct.first
                shifted = punct.second
            }
        }
        return if (shifted) {
            listOf(
                intArrayOf(shiftKey(), 1),
                intArrayOf(base, 1),
                intArrayOf(base, 0),
                intArrayOf(shiftKey(), 0)
            )
        } else {
            listOf(intArrayOf(base, 1), intArrayOf(base, 0))
        }
    }

    private fun letterKey(lower: Char): Int = 0x61 + (lower - 'a')

    private fun digitKey(ch: Char): Int = 0x30 + (ch - '0')

    // char -> (unshifted base keysym, needs Shift). X11 keysyms
    // for printable ASCII are the ASCII codes themselves; a shifted
    // symbol taps its base key with Shift held (same as the GUI).
    private val PUNCT: Map<Char, Pair<Int, Boolean>> = mapOf(
        '-' to Pair(0x2d, false), '_' to Pair(0x2d, true),
        '=' to Pair(0x3d, false), '+' to Pair(0x3d, true),
        '[' to Pair(0x5b, false), '{' to Pair(0x5b, true),
        ']' to Pair(0x5d, false), '}' to Pair(0x5d, true),
        '\\' to Pair(0x5c, false), '|' to Pair(0x5c, true),
        ';' to Pair(0x3b, false), ':' to Pair(0x3b, true),
        '\'' to Pair(0x27, false), '"' to Pair(0x27, true),
        ',' to Pair(0x2c, false), '<' to Pair(0x2c, true),
        '.' to Pair(0x2e, false), '>' to Pair(0x2e, true),
        '/' to Pair(0x2f, false), '?' to Pair(0x2f, true),
        '`' to Pair(0x60, false), '~' to Pair(0x60, true),
        '!' to Pair(0x31, true), '@' to Pair(0x32, true),
        '#' to Pair(0x33, true), '$' to Pair(0x34, true),
        '%' to Pair(0x35, true), '^' to Pair(0x36, true),
        '&' to Pair(0x37, true), '*' to Pair(0x38, true),
        '(' to Pair(0x39, true), ')' to Pair(0x30, true)
    )
}
