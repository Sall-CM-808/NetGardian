package com.aurora.security.model;

import java.time.Instant;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Représente un hôte actif avec des informations enrichies comme le TTL, l'OS détecté, le fabricant MAC, etc.
 * Conçu pour rester compatible avec les getters attendus par l'UI (getHostname, getRttMillis, getDiscoveredAt...).
 */
public class EnhancedHost {

    // Données de base d'un ActiveHost
    private final String ip;
    private final String hostname;
    private final long rttMillis;
    private final Instant discoveredAt;

    // Enrichissements
    private final Integer ttl;
    private final String macAddress;
    private final String vendor;
    private final String osGuess;
    private final float osConfidence;
    private final int dangerScore;
    private final Map<String, String> metadata;

    /**
    * Constructeur complet pour un hôte enrichi.
    */
    public EnhancedHost(String ip, String hostname, long rttMillis, Instant discoveredAt,
                        Integer ttl, String macAddress, String vendor,
                        String osGuess, float osConfidence, int dangerScore,
                        Map<String, String> metadata) {
        this.ip = ip;
        this.hostname = hostname;
        this.rttMillis = rttMillis;
        this.discoveredAt = discoveredAt;
        this.ttl = ttl;
        this.macAddress = macAddress;
        this.vendor = vendor;
        this.osGuess = osGuess;
        this.osConfidence = osConfidence;
        this.dangerScore = dangerScore;
        this.metadata = metadata != null ? new HashMap<>(metadata) : new HashMap<>();
    }

    /**
     * Constructeur à partir d'un ActiveHost existant.
     */
    public EnhancedHost(ActiveHost host) {
        this(host.getIp(), host.hostname(), host.rttMillis(), host.discoveredAt(),
             null, null, null, null, 0.0f, 0, null);
    }

    /**
     * Constructeur à partir d'un ActiveHost avec TTL.
     */
    public EnhancedHost(ActiveHost host, Integer ttl) {
        this(host.getIp(), host.hostname(), host.rttMillis(), host.discoveredAt(),
             ttl, null, null, null, 0.0f, 0, null);
    }

    /**
     * Crée un nouvel EnhancedHost avec les mêmes données de base mais des informations enrichies mises à jour.
     */
    public EnhancedHost withEnhancements(Integer ttl, String macAddress, String vendor,
                                         String osGuess, float osConfidence, int dangerScore,
                                         Map<String, String> metadata) {
        return new EnhancedHost(
            ip, hostname, rttMillis, discoveredAt,
            ttl != null ? ttl : this.ttl,
            macAddress != null ? macAddress : this.macAddress,
            vendor != null ? vendor : this.vendor,
            osGuess != null ? osGuess : this.osGuess,
            osGuess != null ? osConfidence : this.osConfidence,
            dangerScore > 0 ? dangerScore : this.dangerScore,
            metadata != null ? metadata : this.metadata
        );
    }

    /**
     * Ajoute une métadonnée à l'hôte.
     */
    public EnhancedHost withMetadata(String key, String value) {
        Map<String, String> newMetadata = new HashMap<>(this.metadata);
        newMetadata.put(key, value);
        return new EnhancedHost(
            ip, hostname, rttMillis, discoveredAt,
            ttl, macAddress, vendor, osGuess, osConfidence, dangerScore, newMetadata
        );
    }

    // Getters compatibles avec l'UI existante
    public String getIp() { return ip; }
    public String getHostname() { return hostname; }
    public long getRttMillis() { return rttMillis; }
    public Instant getDiscoveredAt() { return discoveredAt; }
    public Integer getTtl() { return ttl; }
    public String getMacAddress() { return macAddress; }
    public String getVendor() { return vendor; }
    public String getOsGuess() { return osGuess; }
    public float getOsConfidence() { return osConfidence; }
    public int getDangerScore() { return dangerScore; }
    public Map<String, String> getMetadata() { return Collections.unmodifiableMap(metadata); }
    public String getMetadata(String key) { return metadata.get(key); }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        EnhancedHost that = (EnhancedHost) o;
        return Objects.equals(ip, that.ip);
    }

    @Override
    public int hashCode() {
        return Objects.hash(ip);
    }

    @Override
    public String toString() {
        StringBuilder sb = new StringBuilder(ip);
        if (hostname != null && !hostname.isBlank()) sb.append(" (" + hostname + ")");
        sb.append(" - ").append(rttMillis).append("ms");
        if (ttl != null) sb.append(" TTL=").append(ttl);
        if (macAddress != null) sb.append(" MAC=").append(macAddress);
        if (vendor != null) sb.append(" (").append(vendor).append(")");
        if (osGuess != null) sb.append(" OS=").append(osGuess);
        if (dangerScore > 0) sb.append(" RISK=").append(dangerScore);
        return sb.toString();
    }
}
