package com.aurora.security.antivirus;

import java.io.FileInputStream;
import java.io.OutputStream;
import java.io.InputStream;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.util.HexFormat;

public class HashService {
    public String sha256(java.io.File file) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = new FileInputStream(file);
             DigestInputStream dis = new DigestInputStream(in, md);
             OutputStream sink = OutputStream.nullOutputStream()) {
            dis.transferTo(sink);
        }
        byte[] digest = md.digest();
        return HexFormat.of().formatHex(digest);
    }
}
