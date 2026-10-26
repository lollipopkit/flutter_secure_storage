package com.it_nomads.fluttersecurestorage.ciphers;

import org.junit.Test;

import java.security.KeyPairGenerator;

import javax.crypto.spec.SecretKeySpec;

import static org.junit.Assert.assertEquals;

public class KeyCipherImplementationRSA18Test {

    @Test
    public void privateKeyIsKeptWhetherOrNotItsCertificateReads() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(1024);
        assertEquals(KeyCipherImplementationRSA18.KeyPairAction.KEEP,
                KeyCipherImplementationRSA18.keyPairAction(generator.generateKeyPair().getPrivate()));
    }

    @Test
    public void siblingSecretKeyIsReplaced() {
        assertEquals(KeyCipherImplementationRSA18.KeyPairAction.REPLACE,
                KeyCipherImplementationRSA18.keyPairAction(new SecretKeySpec(new byte[16], "AES")));
    }

    @Test
    public void missingKeyIsCreated() {
        assertEquals(KeyCipherImplementationRSA18.KeyPairAction.CREATE,
                KeyCipherImplementationRSA18.keyPairAction(null));
    }
}
