package eu.appwerf.eapenroll

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Which fields of a new setup link differ from the current enrollment's. */
class SetupReplacementTest {
    private val server = "https://enroll.example.org:8443"
    private val otherServer = "https://other.example.org"
    private val ca = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    private val otherCa = "ff".repeat(32)

    @Test
    fun sameServerAndCaDifferInNeither() {
        val differences = setupLinkDifferences(server, ca, server, ca)
        assertFalse(differences.differentServer)
        assertFalse(differences.differentCa)
    }

    @Test
    fun differentServerOnly() {
        val differences = setupLinkDifferences(server, ca, otherServer, ca)
        assertTrue(differences.differentServer)
        assertFalse(differences.differentCa)
    }

    @Test
    fun differentCaOnly() {
        val differences = setupLinkDifferences(server, ca, server, otherCa)
        assertFalse(differences.differentServer)
        assertTrue(differences.differentCa)
    }

    @Test
    fun caComparisonIgnoresCase() {
        val differences = setupLinkDifferences(server, ca.uppercase(), server, ca)
        assertFalse(differences.differentCa)
    }

    @Test
    fun fingerprintIsShownInColonSeparatedPairs() {
        assertEquals(
            "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:" +
                "01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF",
            formatCaFingerprint(ca),
        )
    }
}
