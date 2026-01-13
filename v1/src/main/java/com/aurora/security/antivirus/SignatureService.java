package com.aurora.security.antivirus;

import com.google.gson.Gson;
import com.google.gson.annotations.SerializedName;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

public class SignatureService {
    private final Set<String> knownSha256;
    private final int version;

    public SignatureService() {
        Signatures data = load();
        this.version = data.version;
        Set<String> set = new HashSet<>();
        for (Signature s : data.signatures) {
            set.add(normalize(s.sha256));
        }
        this.knownSha256 = Collections.unmodifiableSet(set);
    }

    public boolean isMalicious(String sha256) {
        return knownSha256.contains(normalize(sha256));
    }

    @SuppressWarnings("unused")
    public int getVersion() { return version; }

    private Signatures load() {
        try (InputStream in = getClass().getResourceAsStream("/signatures.json")) {
            if (in == null) {
                return new Signatures(1, List.of());
            }
            try (InputStreamReader r = new InputStreamReader(in, StandardCharsets.UTF_8)) {
                return new Gson().fromJson(r, Signatures.class);
            }
        } catch (Exception e) {
            return new Signatures(1, List.of());
        }
    }

    private static String normalize(String hex) {
        return hex == null ? "" : hex.toLowerCase().trim();
    }

    private static class Signatures {
        @SerializedName("version") int version;
        @SerializedName("signatures") List<Signature> signatures;
        Signatures(int version, List<Signature> signatures) {
            this.version = version; this.signatures = signatures;
        }
    }

    private static class Signature {
        @SuppressWarnings("unused")
        @SerializedName("name") String name;
        @SerializedName("sha256") String sha256;
    }
}
