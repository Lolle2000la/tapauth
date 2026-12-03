package dev.rourunisen.tapauth.data

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * The Kotlin half of the "a newer Client does not break the prompt" rule: the phone receives the
 * wire id as a plain `Int` through UniFFI, and [ActionKind.fromWire] is the only place it becomes a
 * display value.
 */
class ActionKindTest {

    @Test
    fun testEveryKnownWireCodeMapsToItsConstant() {
        // Pinned one by one rather than derived from `entries`, so a constant with a
        // shifted wire code (and therefore a prompt naming the wrong action) fails here.
        assertEquals(ActionKind.UNSPECIFIED, ActionKind.fromWire(0))
        assertEquals(ActionKind.OTHER, ActionKind.fromWire(1))
        assertEquals(ActionKind.SUDO, ActionKind.fromWire(2))
        assertEquals(ActionKind.SU, ActionKind.fromWire(3))
        assertEquals(ActionKind.REMOTE, ActionKind.fromWire(4))
        assertEquals(ActionKind.LOGIN, ActionKind.fromWire(5))
        assertEquals(ActionKind.SCREEN_UNLOCK, ActionKind.fromWire(6))
        assertEquals(ActionKind.POLKIT, ActionKind.fromWire(7))
    }

    @Test
    fun testUnknownWireCodesMapToUnspecifiedWithoutThrowing() {
        // 8 is the next free tag a newer Client would send, 99 an arbitrary future one, and -1
        // what a signed decode of an out-of-range value would produce. None of them may throw
        // (which would drop the prompt) or come back null.
        assertEquals(ActionKind.UNSPECIFIED, ActionKind.fromWire(8))
        assertEquals(ActionKind.UNSPECIFIED, ActionKind.fromWire(99))
        assertEquals(ActionKind.UNSPECIFIED, ActionKind.fromWire(-1))
    }

    @Test
    fun testUnspecifiedIsTheZeroValue() {
        // The default of `AuthRequest.actionKind` and the mapping for an absent proto field are
        // both the zero value, so an older Client's request renders as unspecified.
        assertEquals(0, ActionKind.UNSPECIFIED.wireCode)
        assertEquals(0, ActionKind.fromWire(0).wireCode)
    }
}
