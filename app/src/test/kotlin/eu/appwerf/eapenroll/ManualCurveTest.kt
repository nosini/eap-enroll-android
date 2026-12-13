package eu.appwerf.eapenroll

import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import org.junit.Assert.assertEquals
import org.junit.Test

/** The curve manual setup uses for a saved preference. */
class ManualCurveTest {
    @Test
    fun offeredCurvesStay() {
        assertEquals("secp521r1", manualCurveOrDefault("secp521r1"))
        assertEquals("secp384r1", manualCurveOrDefault("secp384r1"))
    }

    @Test
    fun savedP521FallsBackToP384WithoutTls13() {
        // P-521 needs EAP-TLS 1.3 Wi-Fi can be held to; without it, P-384.
        assertEquals("secp521r1", manualCurveOrDefault("secp521r1", p521Usable = true))
        assertEquals("secp384r1", manualCurveOrDefault("secp521r1", p521Usable = false))
        assertEquals("secp384r1", manualCurveOrDefault("secp384r1", p521Usable = false))
        assertEquals("secp384r1", manualCurveOrDefault("secp384r1", p521Usable = true))
    }

    @Test
    fun savedP256FallsBackToP384() {
        // An older app version saved P-256; manual setup no longer offers it.
        assertEquals("secp384r1", manualCurveOrDefault("secp256r1"))
        assertEquals("secp384r1", manualCurveOrDefault(null))
        assertEquals("secp384r1", manualCurveOrDefault("unknown"))
    }

    @Test
    fun softwareGenerationHandlesP521() {
        // The vault generates the key with ECGenParameterSpec(curve), as here.
        val generated = KeyPairGenerator.getInstance("EC")
            .apply { initialize(ECGenParameterSpec(manualCurveOrDefault("secp521r1"))) }
            .generateKeyPair()
        assertEquals(521, (generated.public as ECPublicKey).params.curve.field.fieldSize)
        // And its CSR is signed with SHA-512 (checked in CsrTest for P-521).
        Csr.create(generated, "user.name")
    }
}
