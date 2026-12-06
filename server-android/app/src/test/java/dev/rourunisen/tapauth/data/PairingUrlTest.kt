package dev.rourunisen.tapauth.data

import com.google.gson.JsonParser
import java.io.File
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PairingUrlTest {

    // 32 hex chars (16 bytes) and 64 hex chars (32 bytes), as a v2 QR code carries them.
    private val sessionId = "00112233445566778899aabbccddeeff"
    private val publicKey = "ab".repeat(32)
    private val pairingPsk = "cd".repeat(32)

    private val sessionIdBytes =
        byteArrayOf(
            0x00,
            0x11,
            0x22,
            0x33,
            0x44,
            0x55,
            0x66,
            0x77,
            0x88.toByte(),
            0x99.toByte(),
            0xaa.toByte(),
            0xbb.toByte(),
            0xcc.toByte(),
            0xdd.toByte(),
            0xee.toByte(),
            0xff.toByte(),
        )

    @Test
    fun testParsesAllSevenFields() {
        val parsed =
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&p=36692" +
                    "&ip4=192.168.1.5&ip6=fe80::1",
            )

        assertNotNull(parsed)
        assertEquals(2, parsed!!.version)
        assertEquals(sessionId, parsed.sessionId)
        assertEquals(publicKey, parsed.publicKey)
        assertEquals(pairingPsk, parsed.pairingPsk)
        assertEquals(36692, parsed.port)
        assertEquals("192.168.1.5", parsed.ipv4)
        assertEquals("fe80::1", parsed.ipv6)
    }

    @Test
    fun testVersionOneRejected() {
        assertNull(
            PairingUrl.parse(
                "tapauth://pair?v=1&sid=$sessionId&pk=$publicKey&k=$pairingPsk&p=36692",
            ),
        )
    }

    @Test
    fun testMissingVersionRejected() {
        assertNull(
            PairingUrl.parse(
                "tapauth://pair?sid=$sessionId&pk=$publicKey&k=$pairingPsk&p=36692",
            ),
        )
    }

    @Test
    fun testWrongSchemeRejected() {
        assertNull(
            PairingUrl.parse(
                "https://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&p=36692",
            ),
        )
        assertNull(PairingUrl.parse("tapauth://pair"))
    }

    @Test
    fun testMissingSessionIdRejected() {
        assertNull(
            PairingUrl.parse("tapauth://pair?v=2&pk=$publicKey&k=$pairingPsk&p=36692"),
        )
    }

    @Test
    fun testMissingPublicKeyRejected() {
        assertNull(
            PairingUrl.parse("tapauth://pair?v=2&sid=$sessionId&k=$pairingPsk&p=36692"),
        )
    }

    @Test
    fun testMissingPairingPskRejected() {
        assertNull(
            PairingUrl.parse("tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&p=36692"),
        )
    }

    @Test
    fun testMalformedSessionIdRejected() {
        val shortSid = sessionId.dropLast(2) // 30 hex chars
        val longSid = sessionId + "00" // 34 hex chars
        val nonHexSid = sessionId.dropLast(2) + "zz" // 32 chars, not hex

        assertNull(PairingUrl.parse("tapauth://pair?v=2&sid=$shortSid&pk=$publicKey&k=$pairingPsk"))
        assertNull(PairingUrl.parse("tapauth://pair?v=2&sid=$longSid&pk=$publicKey&k=$pairingPsk"))
        assertNull(
            PairingUrl.parse("tapauth://pair?v=2&sid=$nonHexSid&pk=$publicKey&k=$pairingPsk"),
        )
    }

    @Test
    fun testMalformedPublicKeyRejected() {
        val shortPk = publicKey.dropLast(2) // 62 hex chars
        val longPk = publicKey + "00" // 66 hex chars
        val nonHexPk = publicKey.dropLast(2) + "zz" // 64 chars, not hex

        assertNull(PairingUrl.parse("tapauth://pair?v=2&sid=$sessionId&pk=$shortPk&k=$pairingPsk"))
        assertNull(PairingUrl.parse("tapauth://pair?v=2&sid=$sessionId&pk=$longPk&k=$pairingPsk"))
        assertNull(
            PairingUrl.parse("tapauth://pair?v=2&sid=$sessionId&pk=$nonHexPk&k=$pairingPsk"),
        )
    }

    @Test
    fun testMalformedPairingPskRejected() {
        val shortPsk = pairingPsk.dropLast(1) // 63 hex chars
        val longPsk = pairingPsk + "0" // 65 hex chars
        val nonHexPsk = pairingPsk.dropLast(2) + "zz" // 64 chars, not hex

        assertNull(PairingUrl.parse("tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$shortPsk"))
        assertNull(PairingUrl.parse("tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$longPsk"))
        assertNull(
            PairingUrl.parse("tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$nonHexPsk"),
        )
    }

    @Test
    fun testAllZeroPublicKeyRejected() {
        val allZeroPk = "0".repeat(64)

        assertNull(
            PairingUrl.parse("tapauth://pair?v=2&sid=$sessionId&pk=$allZeroPk&k=$pairingPsk"),
        )
        assertNull(
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$allZeroPk&k=$pairingPsk&p=36692",
            ),
        )

        assertNotNull(
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=${"0".repeat(63)}1&k=$pairingPsk&p=36692",
            ),
        )
    }

    @Test
    fun testAllZeroPairingPskRejected() {
        val allZeroPsk = "0".repeat(64)
        assertNull(
            PairingUrl.parse("tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$allZeroPsk"),
        )
        assertNotNull(
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=${"0".repeat(63)}1",
            ),
        )
    }

    @Test
    fun testAbsentPortYieldsNullPort() {
        // BLE-only pairing: no UDP endpoint in the QR code.
        val parsed =
            PairingUrl.parse("tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk")

        assertNotNull(parsed)
        assertNull(parsed!!.port)
        assertNull(parsed.ipv4)
        assertNull(parsed.ipv6)
    }

    @Test
    fun testAbsentAddressesParse() {
        val parsed =
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&p=36692",
            )

        assertNotNull(parsed)
        assertEquals(36692, parsed!!.port)
        assertNull(parsed.ipv4)
        assertNull(parsed.ipv6)
    }

    @Test
    fun testOutOfRangePortRejected() {
        assertNull(
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&p=0",
            ),
        )
        assertNull(
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&p=70000",
            ),
        )
        assertNull(
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&p=abc",
            ),
        )
    }

    @Test
    fun testPercentEncodedValuesDecoded() {
        val parsed =
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&p=36692" +
                    "&ip6=fe80%3A%3A1",
            )

        assertNotNull(parsed)
        assertEquals("fe80::1", parsed!!.ipv6)
    }

    @Test
    fun testSessionIdBytesRoundTripHex() {
        val parsed =
            PairingUrl.parse("tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk")

        assertNotNull(parsed)
        assertArrayEquals(sessionIdBytes, parsed!!.sessionIdBytes())
    }

    @Test
    fun testPublicKeyAndPairingPskBytesRoundTripHex() {
        val parsed =
            PairingUrl.parse("tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk")

        assertNotNull(parsed)
        assertArrayEquals(ByteArray(32) { 0xab.toByte() }, parsed!!.publicKeyBytes())
        assertArrayEquals(ByteArray(32) { 0xcd.toByte() }, parsed.pairingPskBytes())
    }

    @Test
    fun testToStringAndRedactForLogHidePairingPsk() {
        val url =
            "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&p=36692&ip4=1.2.3.4"
        val parsed = PairingUrl.parse(url)!!
        assertFalse(parsed.toString().contains(pairingPsk))
        assertTrue(parsed.toString().contains("pairingPsk=<redacted>"))

        val redacted = PairingUrl.redactForLog(url)
        assertFalse(redacted.contains(pairingPsk))
        assertTrue(redacted.contains("&k=<redacted>&p=36692"))

        val encodedKeyUrl =
            "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&%6b=$pairingPsk&p=36692"
        val redactedEncoded = PairingUrl.redactForLog(encodedKeyUrl)
        assertFalse(redactedEncoded.contains(pairingPsk))
        assertTrue(redactedEncoded.contains("&%6b=<redacted>&p=36692"))

        assertEquals("not-a-query", PairingUrl.redactForLog("not-a-query"))
    }

    /** A repeated key is refused rather than resolved first-wins or last-wins. */
    @Test
    fun testDuplicateKeyRejected() {
        assertNull(
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&pk=${"0".repeat(63)}1" +
                    "&k=$pairingPsk",
            ),
        )
        assertNull(
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk" +
                    "&k=${"0".repeat(63)}1",
            ),
        )
        assertNull(
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&sid=$sessionId&pk=$publicKey&k=$pairingPsk",
            ),
        )
        assertNull(
            PairingUrl.parse(
                "tapauth://pair?v=2&v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk",
            ),
        )
        assertNull(
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&serial=1&serial=2",
            ),
        )
    }

    /** The 512-byte cap, measured in UTF-8 bytes exactly as `MAX_PAIRING_URL_LEN` measures it. */
    @Test
    fun testOverlongUrlRejected() {
        val base = "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&note="
        assertEquals(196, base.length)

        val atCap = base + "x".repeat(512 - base.length)
        assertEquals(512, atCap.toByteArray(Charsets.UTF_8).size)
        assertNotNull("a URL of exactly 512 bytes is still a pairing URL", PairingUrl.parse(atCap))

        val overCap = atCap + "y"
        assertEquals(513, overCap.toByteArray(Charsets.UTF_8).size)
        assertNull(PairingUrl.parse(overCap))

        val wide = base + "\u00e9".repeat(300)
        assertTrue(wide.length < 512)
        assertTrue(wide.toByteArray(Charsets.UTF_8).size > 512)
        assertNull(PairingUrl.parse(wide))
    }

    @Test
    fun testMalformedPercentEscapeRejected() {
        for (bad in listOf("%", "%2", "%zz", "%2G", "%FF", "%C3%A9")) {
            assertNull(
                "escape '$bad' must be refused",
                PairingUrl.parse(
                    "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&ip6=fe80$bad",
                ),
            )
        }
        assertNull(
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&x=%zz",
            ),
        )
    }

    @Test
    fun testPortMustBeAsciiDigits() {
        for (port in listOf("+36692", "٣٦٦٩٢", "3 6692", "0x8f54")) {
            assertNull(
                "port '$port' must be refused",
                PairingUrl.parse(
                    "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&p=$port",
                ),
            )
        }
    }

    @Test
    fun testNonAsciiHexRejected() {
        assertNull(
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=${"０".repeat(64)}&k=$pairingPsk",
            ),
        )
        assertNull(
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=${"０".repeat(32)}&pk=$publicKey&k=$pairingPsk",
            ),
        )
        assertNull(
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=${"０".repeat(64)}",
            ),
        )
    }

    @Test
    fun testEmptyAddressValuesRejected() {
        assertNull(
            PairingUrl.parse("tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&ip4="),
        )
        assertNull(
            PairingUrl.parse("tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&ip6="),
        )
    }

    @Test
    fun testAddressFieldsMustBeIpLiterals() {
        for (bad in
            listOf(
                "example.com",
                "1.2.3",
                "999.1.1.1",
                "01.2.3.4",
                "1.2.3.4 ",
            )) {
            assertNull(
                "ip4 '$bad' must be refused",
                PairingUrl.parse(
                    "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&ip4=$bad",
                ),
            )
        }
        for (bad in listOf("example.com", "fe80::1%25eth0", "[::1]", "1:2:3:4:5:6:7:8:9")) {
            assertNull(
                "ip6 '$bad' must be refused",
                PairingUrl.parse(
                    "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&ip6=$bad",
                ),
            )
        }

        val compressed =
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&ip6=2001:db8::1",
            )
        val expanded =
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk" +
                    "&ip6=2001:0db8:0000:0000:0000:0000:0000:0001",
            )
        assertEquals("2001:db8::1", compressed!!.ipv6)
        assertEquals("2001:db8::1", expanded!!.ipv6)

        val ipv4 =
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&ip4=1.2.3.4",
            )
        assertEquals("1.2.3.4", ipv4!!.ipv4)
    }

    @Test
    fun testUnknownQueryKeyIgnored() {
        val parsed =
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk" +
                    "&p=36692&serial=9f",
            )

        assertNotNull(parsed)
        assertEquals(36692, parsed!!.port)
    }

    @Test
    fun testMalformedPairRejected() {
        assertNull(
            PairingUrl.parse("tapauth://pair?v=2&sid$sessionId&pk=$publicKey&k=$pairingPsk"),
        )
        assertNull(
            PairingUrl.parse("tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&"),
        )
        assertNull(
            PairingUrl.parse(
                "tapauth://pair?v=2&sid=$sessionId&pk=$publicKey&k=$pairingPsk&p=36=692",
            ),
        )
    }

    @Test
    fun testSharedVectorsAreHonoured() {
        assertTrue(
            "vector file ${VECTORS_FILE.absolutePath} not found (test working directory " +
                "${File(".").absolutePath})",
            VECTORS_FILE.isFile,
        )
        val vectors =
            JsonParser.parseString(VECTORS_FILE.readText()).asJsonObject.getAsJsonArray("cases")

        assertEquals(
            "the shared vector file must hold exactly $EXPECTED_VECTOR_CASES cases",
            EXPECTED_VECTOR_CASES,
            vectors.size(),
        )
        for (element in vectors) {
            val case = element.asJsonObject
            val name = case.get("name").asString
            val url = case.get("url").asString
            val accept = case.get("accept").asBoolean
            val parsed = PairingUrl.parse(url)

            if (!accept) {
                assertNull("vector '$name' must be refused: $url", parsed)
                continue
            }

            assertNotNull("vector '$name' must parse: $url", parsed)
            assertEquals("vector '$name' sid", case.get("sid").asString, parsed!!.sessionId)
            assertEquals("vector '$name' pk", case.get("pk").asString, parsed.publicKey)
            assertEquals("vector '$name' k", case.get("k").asString, parsed.pairingPsk)
            val port = case.get("port")
            if (port.isJsonNull) {
                assertNull("vector '$name' port", parsed.port)
            } else {
                assertEquals("vector '$name' port", port.asInt, parsed.port)
            }
            val ip4 = case.get("ip4")
            assertEquals(
                "vector '$name' ip4",
                if (ip4.isJsonNull) null else ip4.asString,
                parsed.ipv4,
            )
            val ip6 = case.get("ip6")
            assertEquals(
                "vector '$name' ip6",
                if (ip6.isJsonNull) null else ip6.asString,
                parsed.ipv6,
            )
        }
    }

    private companion object {
        val VECTORS_FILE = File("../../shared/testdata/pairing_url_vectors.json")

        /** Must equal `EXPECTED_CASES` in `models.rs`; see [testSharedVectorsAreHonoured]. */
        const val EXPECTED_VECTOR_CASES = 55
    }
}
