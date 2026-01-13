package com.aurora.security.network;

import com.aurora.security.model.EnhancedHost;
import com.aurora.security.model.PortScanResult;
import com.aurora.security.model.PortState;

import java.util.*;

/**
 * Service de détection du système d'exploitation basé sur les TTL et les ports ouverts.
 */
public class OsFingerprint {

    /**
     * Résultat de la détection d'OS.
     */
    public static class OsDetectionResult {
        private final String osName;
        private final float confidence;
        private final List<String> signals;

        public OsDetectionResult(String osName, float confidence, List<String> signals) {
            this.osName = osName;
            this.confidence = confidence;
            this.signals = signals;
        }

        public String getOsName() {
            return osName;
        }

        public float getConfidence() {
            return confidence;
        }

        public List<String> getSignals() {
            return Collections.unmodifiableList(signals);
        }
    }

    // TTL typiques par OS
    private static final Map<String, Integer> OS_TTL_MAP = Map.of(
        "Linux/Android", 64,
        "Windows", 128,
        "Cisco/Network", 255
    );

    // Ports caractéristiques par OS
    private static final Map<String, List<Integer>> OS_PORTS_MAP = Map.of(
        "Windows", List.of(135, 139, 445, 3389),
        "Linux", List.of(22, 111, 631),
        "macOS", List.of(22, 548, 5000),
        "Router", List.of(23, 53, 80, 443)
    );

    /**
     * Détecte l'OS d'un hôte à partir de son TTL.
     *
     * @param ttl Valeur TTL
     * @return Résultat de la détection d'OS
     */
    public OsDetectionResult detectOsByTtl(Integer ttl) {
        if (ttl == null) {
            return new OsDetectionResult("Unknown", 0.0f, List.of("No TTL available"));
        }

        String bestMatch = "Unknown";
        int closestDiff = Integer.MAX_VALUE;
        float confidence = 0.0f;

        for (Map.Entry<String, Integer> entry : OS_TTL_MAP.entrySet()) {
            int diff = Math.abs(ttl - entry.getValue());
            if (diff < closestDiff) {
                closestDiff = diff;
                bestMatch = entry.getKey();
                
                // Calcul de la confiance: 1.0 pour une correspondance exacte, diminue avec l'écart
                confidence = Math.max(0.0f, 1.0f - (diff / 64.0f));
            }
        }

        return new OsDetectionResult(bestMatch, confidence, 
            List.of("TTL=" + ttl + " (typical for " + bestMatch + " is " + 
                   OS_TTL_MAP.getOrDefault(bestMatch, 0) + ")"));
    }

    /**
     * Détecte l'OS d'un hôte à partir des ports ouverts.
     *
     * @param portScan Résultat du scan de ports
     * @return Résultat de la détection d'OS
     */
    public OsDetectionResult detectOsByPorts(PortScanResult portScan) {
        if (portScan == null) {
            return new OsDetectionResult("Unknown", 0.0f, List.of("No port scan data"));
        }

        Map<String, Integer> osScores = new HashMap<>();
        List<String> signals = new ArrayList<>();

        // Récupérer les ports ouverts
        Set<Integer> openPorts = new HashSet<>();
        for (Map.Entry<Integer, PortState> entry : portScan.getPortStates().entrySet()) {
            if (entry.getValue() == PortState.OPEN) {
                openPorts.add(entry.getKey());
            }
        }

        if (openPorts.isEmpty()) {
            return new OsDetectionResult("Unknown", 0.0f, List.of("No open ports"));
        }

        // Calculer les scores pour chaque OS
        for (Map.Entry<String, List<Integer>> entry : OS_PORTS_MAP.entrySet()) {
            String os = entry.getKey();
            List<Integer> typicalPorts = entry.getValue();
            
            int matches = 0;
            for (Integer port : typicalPorts) {
                if (openPorts.contains(port)) {
                    matches++;
                    signals.add("Port " + port + " open (typical for " + os + ")");
                }
            }
            
            if (matches > 0) {
                osScores.put(os, matches);
            }
        }

        if (osScores.isEmpty()) {
            return new OsDetectionResult("Unknown", 0.0f, List.of("No characteristic ports found"));
        }

        // Trouver l'OS avec le score le plus élevé
        String bestMatch = osScores.entrySet().stream()
            .max(Map.Entry.comparingByValue())
            .map(Map.Entry::getKey)
            .orElse("Unknown");

        int maxScore = osScores.getOrDefault(bestMatch, 0);
        int totalPorts = OS_PORTS_MAP.getOrDefault(bestMatch, List.of()).size();
        float confidence = totalPorts > 0 ? (float) maxScore / totalPorts : 0.0f;

        return new OsDetectionResult(bestMatch, confidence, signals);
    }

    /**
     * Combine les détections TTL et ports pour une estimation plus précise.
     *
     * @param host Hôte avec TTL
     * @param portScan Résultat du scan de ports
     * @return Hôte enrichi avec les informations d'OS
     */
    public EnhancedHost fingerprint(EnhancedHost host, PortScanResult portScan) {
        OsDetectionResult ttlResult = detectOsByTtl(host.getTtl());
        OsDetectionResult portsResult = detectOsByPorts(portScan);
        
        // Si les deux méthodes donnent le même OS, confiance élevée
        if (ttlResult.getOsName().equals(portsResult.getOsName()) && 
            !ttlResult.getOsName().equals("Unknown")) {
            float combinedConfidence = Math.min(1.0f, ttlResult.getConfidence() + portsResult.getConfidence());
            
            List<String> combinedSignals = new ArrayList<>(ttlResult.getSignals());
            combinedSignals.addAll(portsResult.getSignals());
            
            return host.withEnhancements(
                host.getTtl(), host.getMacAddress(), host.getVendor(),
                ttlResult.getOsName(), combinedConfidence, host.getDangerScore(),
                null
            );
        }
        
        // Sinon, on prend le résultat avec la confiance la plus élevée
        if (ttlResult.getConfidence() >= portsResult.getConfidence()) {
            return host.withEnhancements(
                host.getTtl(), host.getMacAddress(), host.getVendor(),
                ttlResult.getOsName(), ttlResult.getConfidence(), host.getDangerScore(),
                null
            );
        } else {
            return host.withEnhancements(
                host.getTtl(), host.getMacAddress(), host.getVendor(),
                portsResult.getOsName(), portsResult.getConfidence(), host.getDangerScore(),
                null
            );
        }
    }
}
