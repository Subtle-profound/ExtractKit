package com.extractkit.app

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DisclaimerVersionTest {
    @Test fun olderAgreementAsksAgainAfterTermsChange() {
        assertTrue(disclaimerAccepted(savedVersion = 1, current = 1))
        assertTrue(disclaimerAccepted(savedVersion = 2, current = 1))
        assertFalse(disclaimerAccepted(savedVersion = 1, current = 2))
    }

    @Test fun freshInstallHasNotAcceptedCurrentTerms() {
        assertFalse(disclaimerAccepted(savedVersion = 0, current = DISCLAIMER_VERSION))
        assertTrue(DISCLAIMER_VERSION >= 1)
    }
}
