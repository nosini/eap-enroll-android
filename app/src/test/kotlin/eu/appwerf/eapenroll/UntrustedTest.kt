package eu.appwerf.eapenroll

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UntrustedTest {
    @Test
    fun textReplacesControlsAndSeparators() {
        val input = "a\u0000b\u001Fc\u007Fd\u0080e\u009Ff\u2028g\u2029h\r\ni\tj"
        val r = "\uFFFD"
        val expected = "a" + r + "b" + r + "c" + r + "d" + r + "e" + r + "f" + r + "g" + r + "h" + r + r + "i" + r + "j"
        assertEquals(expected, Untrusted.text(input))
    }

    @Test
    fun textReplacesEveryBidiControl() {
        val bidi = listOf(
            '\u061C', '\u200E', '\u200F',
            '\u202A', '\u202B', '\u202C', '\u202D', '\u202E',
            '\u2066', '\u2067', '\u2068', '\u2069',
        )
        for (char in bidi) {
            assertEquals("U+${char.code.toString(16)}", "x\uFFFDy", Untrusted.text("x${char}y"))
        }
    }

    @Test
    fun textKeepsOrdinaryTextAndTruncatesWithAnEllipsis() {
        assertEquals("The server said no: 42°", Untrusted.text("The server said no: 42°"))
        val truncated = Untrusted.text("x".repeat(300))
        assertEquals(200, truncated.length)
        assertEquals("x".repeat(199) + "\u2026", truncated)
        assertEquals("x".repeat(200), Untrusted.text("x".repeat(200)))
    }

    @Test
    fun logTextKeepsLineBreaksAndTabs() {
        val input = "a\nb\tc\u0001d\u0085e\u202Ef\u007F"
        assertEquals("a\nb\tc\uFFFDd\uFFFDe\uFFFDf\uFFFD", Untrusted.logText(input))
    }

    @Test
    fun appLogStripsBidiAndControlCharacters() {
        AppLog.add("log entry\nsecond\u202Eline\u0001", toLogcat = false)
        assertTrue(AppLog.text(), AppLog.text().contains("log entry\nsecond\uFFFDline\uFFFD"))
    }
}
