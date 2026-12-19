package dev.rourunisen.tapauth

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element

/**
 * Regression guard for T21: verifies that `AndroidManifest.xml` disables cloud backup and that both
 * `backup_rules.xml` and `data_extraction_rules.xml` explicitly exclude the paired-device CSK store
 * (`tapauth_devices.xml`) and the wrapped server keypair (`tapauth_server_keypair.xml`).
 */
class BackupRulesConfigTest {

    private fun appMainDir(): File {
        var dir: File? = File(System.getProperty("user.dir") ?: ".")
        while (dir != null) {
            val candidate = File(dir, "app/src/main/AndroidManifest.xml")
            if (candidate.exists()) return candidate.parentFile!!
            val nested = File(dir, "server-android/app/src/main/AndroidManifest.xml")
            if (nested.exists()) return nested.parentFile!!
            dir = dir.parentFile
        }
        error(
            "Could not locate app/src/main/AndroidManifest.xml from ${System.getProperty("user.dir")}",
        )
    }

    private fun parseXml(file: File): Element =
        DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file).documentElement

    private fun excludedSharedPrefs(parent: Element): Set<String> {
        val nodes = parent.getElementsByTagName("exclude")
        val prefs = mutableSetOf<String>()
        for (i in 0 until nodes.length) {
            val el = nodes.item(i) as Element
            if (el.getAttribute("domain") == "sharedpref") {
                prefs.add(el.getAttribute("path"))
            }
        }
        return prefs
    }

    @Test
    fun manifestDisablesBackupAndBothXmlRulesExcludeSensitivePrefs() {
        val mainDir = appMainDir()
        val manifest = parseXml(File(mainDir, "AndroidManifest.xml"))
        val app = manifest.getElementsByTagName("application").item(0) as Element
        assertEquals(
            "android:allowBackup must be false",
            "false",
            app.getAttribute("android:allowBackup"),
        )

        val expectedExclusions = setOf("tapauth_devices.xml", "tapauth_server_keypair.xml")

        val backupRules = parseXml(File(mainDir, "res/xml/backup_rules.xml"))
        assertTrue(
            "backup_rules.xml must exclude $expectedExclusions",
            excludedSharedPrefs(backupRules).containsAll(expectedExclusions),
        )

        val extractionRules = parseXml(File(mainDir, "res/xml/data_extraction_rules.xml"))
        val cloudBackup = extractionRules.getElementsByTagName("cloud-backup").item(0) as Element
        val deviceTransfer =
            extractionRules.getElementsByTagName("device-transfer").item(0) as Element
        assertTrue(
            "data_extraction_rules.xml <cloud-backup> must exclude $expectedExclusions",
            excludedSharedPrefs(cloudBackup).containsAll(expectedExclusions),
        )
        assertTrue(
            "data_extraction_rules.xml <device-transfer> must exclude $expectedExclusions",
            excludedSharedPrefs(deviceTransfer).containsAll(expectedExclusions),
        )
    }
}
