package com.aurora.security.model;

public record DetectionResult(String path, String sha256, String signatureName) {

    @Override
    public String toString() {
        String name = (signatureName == null || signatureName.isBlank()) ? "(unknown)" : signatureName;
        return path + "\n  sha256=" + sha256 + "  signature=" + name;
    }
}
