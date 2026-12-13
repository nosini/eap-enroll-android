package eu.appwerf.eapenroll

/**
 * Text from the server, a proxy or any other untrusted peer, made safe to
 * show in errors, the UI, notifications and the activity log: control
 * characters and Unicode bidi controls are replaced, so such text can't
 * fake line breaks or reorder what surrounds it.
 */
object Untrusted {
    private const val REPLACEMENT = '\uFFFD'
    private const val ELLIPSIS = '\u2026'

    /**
     * [value] as one line of text: dangerous characters replaced by
     * U+FFFD, truncated to [max] characters with an ellipsis.
     */
    fun text(value: String, max: Int = 200): String {
        require(max >= 1) { "The untrusted text limit must be positive" }
        val cleaned = replace(value, ::dangerous)
        return if (cleaned.length <= max) cleaned else cleaned.substring(0, max - 1) + ELLIPSIS
    }

    /**
     * [value] for the activity log. The app's own messages may span lines,
     * so line breaks and tabs stay; bidi and other control characters go.
     */
    fun logText(value: String): String = replace(value, ::dangerousInLog)

    private fun replace(value: String, dangerous: (Char) -> Boolean): String {
        val out = StringBuilder(value.length)
        for (char in value) out.append(if (dangerous(char)) REPLACEMENT else char)
        return out.toString()
    }

    /** C0 and C1 controls (DEL included), line and paragraph separators, and bidi controls. */
    private fun dangerous(char: Char): Boolean =
        char.code < 0x20 || char.code == 0x7F || char.code in 0x80..0x9F ||
            char == '\u2028' || char == '\u2029' || bidi(char)

    private fun dangerousInLog(char: Char): Boolean =
        bidi(char) ||
            (char.code < 0x20 && char != '\n' && char != '\t') ||
            char.code == 0x7F || char.code in 0x80..0x9F

    private fun bidi(char: Char): Boolean =
        char == '\u061C' || char == '\u200E' || char == '\u200F' ||
            char in '\u202A'..'\u202E' || char in '\u2066'..'\u2069'
}
