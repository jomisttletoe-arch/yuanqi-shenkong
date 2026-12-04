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
}
