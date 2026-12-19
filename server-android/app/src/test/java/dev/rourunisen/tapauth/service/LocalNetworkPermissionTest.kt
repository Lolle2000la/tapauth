package dev.rourunisen.tapauth.service

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class LocalNetworkPermissionTest {

    @Test
    fun notRequiredOnApi36AndBelow() {
        assertFalse(LocalNetworkPermission.isRequired(36))
        assertFalse(LocalNetworkPermission.isRequired(35))
        assertFalse(LocalNetworkPermission.isRequired(24))
    }

    @Test
    fun requiredOnApi37AndAbove() {
        assertTrue(LocalNetworkPermission.isRequired(37))
        assertTrue(LocalNetworkPermission.isRequired(38))
    }
}
