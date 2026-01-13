package com.aurora.security.network;

import com.aurora.security.model.EnhancedHost;
import com.aurora.security.network.ServiceFingerprint.ServiceInfo;
import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Moteur de détection d'anomalies réseau.
 */
public class AnomalyEngine {

    private static final String DEFAULT_RULES_RESOURCE = "/anomaly_rules.json";
    
    /**
     * Représente une règle d'anomalie.
     */
    public static class AnomalyRule {
        private final String id;
        private final String description;
        private final int severity;
        private final String type;
        private final Map<String, Object> criteria;

        public AnomalyRule(String id, String description, int severity, String type, Map<String, Object> criteria) {
            this.id = id;
            this.description = description;
            this.severity = severity;
            this.type = type;
            this.criteria = criteria;
        }

        public String getId() {
            return id;
        }

        public String getDescription() {
            return description;
        }

        public int getSeverity() {
            return severity;
        }

        public String getType() {
            return type;
        }

        public Map<String, Object> getCriteria() {
            return Collections.unmodifiableMap(criteria);
        }
    }
    
    /**
     * Représente une anomalie détectée.
     */
    public static class Anomaly {
        private final String ruleId;
        private final String description;
        private final int severity;
        private final String details;

        public Anomaly(String ruleId, String description, int severity, String details) {
            this.ruleId = ruleId;
            this.description = description;
            this.severity = severity;
            this.details = details;
        }

        public String getRuleId() {
            return ruleId;
        }

        public String getDescription() {
            return description;
        }

        public int getSeverity() {
            return severity;
        }

        public String getDetails() {
            return details;
        }
    }
    
    private final List<AnomalyRule> rules;
    
    /**
     * Crée un moteur de détection d'anomalies avec les règles par défaut.
     */
    public AnomalyEngine() {
        this(DEFAULT_RULES_RESOURCE);
    }
    
    /**
     * Crée un moteur de détection d'anomalies avec des règles personnalisées.
     *
     * @param rulesResourcePath Chemin de la ressource de règles
     */
    public AnomalyEngine(String rulesResourcePath) {
        List<AnomalyRule> loadedRules = loadRules(rulesResourcePath);
        this.rules = loadedRules != null ? loadedRules : createDefaultRules();
    }
    
    /**
     * Charge les règles d'anomalie depuis une ressource JSON.
     *
     * @param resourcePath Chemin de la ressource
     * @return Liste de règles ou null en cas d'erreur
     */
    private List<AnomalyRule> loadRules(String resourcePath) {
        try (InputStream is = getClass().getResourceAsStream(resourcePath)) {
            if (is == null) {
                System.err.println("Resource not found: " + resourcePath);
                return null;
            }
            
            try (InputStreamReader reader = new InputStreamReader(is, StandardCharsets.UTF_8)) {
                Type type = new TypeToken<List<AnomalyRule>>() {}.getType();
                return new Gson().fromJson(reader, type);
            }
        } catch (Exception e) {
            System.err.println("Error loading anomaly rules: " + e.getMessage());
            return null;
        }
    }
    
    /**
     * Crée des règles d'anomalie par défaut.
     *
     * @return Liste de règles par défaut
     */
    private List<AnomalyRule> createDefaultRules() {
        List<AnomalyRule> defaultRules = new ArrayList<>();
        
        // Règle 1: Telnet ouvert (port 23)
        Map<String, Object> telnetCriteria = new HashMap<>();
        telnetCriteria.put("port", 23);
        defaultRules.add(new AnomalyRule(
            "TELNET_OPEN",
            "Telnet service exposed",
            8,
            "port",
            telnetCriteria
        ));
        
        // Règle 2: SMB ouvert (port 445)
        Map<String, Object> smbCriteria = new HashMap<>();
        smbCriteria.put("port", 445);
        defaultRules.add(new AnomalyRule(
            "SMB_OPEN",
            "SMB service exposed",
            7,
            "port",
            smbCriteria
        ));
        
        // Règle 3: RDP ouvert (port 3389)
        Map<String, Object> rdpCriteria = new HashMap<>();
        rdpCriteria.put("port", 3389);
        defaultRules.add(new AnomalyRule(
            "RDP_OPEN",
            "RDP service exposed",
            6,
            "port",
            rdpCriteria
        ));
        
        // Règle 4: FTP ouvert (port 21)
        Map<String, Object> ftpCriteria = new HashMap<>();
        ftpCriteria.put("port", 21);
        defaultRules.add(new AnomalyRule(
            "FTP_OPEN",
            "FTP service exposed",
            5,
            "port",
            ftpCriteria
        ));
        
        // Règle 5: Trop de ports ouverts
        Map<String, Object> manyPortsCriteria = new HashMap<>();
        manyPortsCriteria.put("threshold", 10);
        defaultRules.add(new AnomalyRule(
            "TOO_MANY_PORTS",
            "Too many open ports",
            6,
            "port_count",
            manyPortsCriteria
        ));
        
        // Règle 6: OS Windows avec SMB ouvert
        Map<String, Object> windowsSmbCriteria = new HashMap<>();
        windowsSmbCriteria.put("os", "Windows");
        windowsSmbCriteria.put("port", 445);
        defaultRules.add(new AnomalyRule(
            "WINDOWS_SMB",
            "Windows with SMB exposed",
            8,
            "os_port",
            windowsSmbCriteria
        ));
        
        return defaultRules;
    }
    
    /**
     * Analyse un hôte et ses services pour détecter des anomalies.
     *
     * @param host Hôte à analyser
     * @param services Services détectés sur l'hôte
     * @return Liste d'anomalies détectées
     */
    public List<Anomaly> analyzeHost(EnhancedHost host, Map<Integer, ServiceInfo> services) {
        if (host == null) {
            return Collections.emptyList();
        }
        
        List<Anomaly> anomalies = new ArrayList<>();
        
        for (AnomalyRule rule : rules) {
            switch (rule.getType()) {
                case "port":
                    checkPortRule(rule, services, anomalies);
                    break;
                case "port_count":
                    checkPortCountRule(rule, services, anomalies);
                    break;
                case "os_port":
                    checkOsPortRule(rule, host, services, anomalies);
                    break;
                case "vendor_port":
                    checkVendorPortRule(rule, host, services, anomalies);
                    break;
            }
        }
        
        return anomalies;
    }
    
    /**
     * Vérifie une règle de type "port".
     */
    private void checkPortRule(AnomalyRule rule, Map<Integer, ServiceInfo> services, List<Anomaly> anomalies) {
        if (services == null || services.isEmpty()) {
            return;
        }
        
        int port = ((Number) rule.getCriteria().get("port")).intValue();
        
        if (services.containsKey(port)) {
            ServiceInfo service = services.get(port);
            String details = "Port " + port + " is open";
            if (service != null && service.getServiceName() != null) {
                details += " (" + service.getServiceName() + ")";
            }
            
            anomalies.add(new Anomaly(
                rule.getId(),
                rule.getDescription(),
                rule.getSeverity(),
                details
            ));
        }
    }
    
    /**
     * Vérifie une règle de type "port_count".
     */
    private void checkPortCountRule(AnomalyRule rule, Map<Integer, ServiceInfo> services, List<Anomaly> anomalies) {
        if (services == null || services.isEmpty()) {
            return;
        }
        
        int threshold = ((Number) rule.getCriteria().get("threshold")).intValue();
        
        if (services.size() >= threshold) {
            anomalies.add(new Anomaly(
                rule.getId(),
                rule.getDescription(),
                rule.getSeverity(),
                "Host has " + services.size() + " open ports (threshold: " + threshold + ")"
            ));
        }
    }
    
    /**
     * Vérifie une règle de type "os_port".
     */
    private void checkOsPortRule(AnomalyRule rule, EnhancedHost host, Map<Integer, ServiceInfo> services, List<Anomaly> anomalies) {
        if (host == null || services == null || services.isEmpty() || host.getOsGuess() == null) {
            return;
        }
        
        String os = (String) rule.getCriteria().get("os");
        int port = ((Number) rule.getCriteria().get("port")).intValue();
        
        if (host.getOsGuess().contains(os) && services.containsKey(port)) {
            anomalies.add(new Anomaly(
                rule.getId(),
                rule.getDescription(),
                rule.getSeverity(),
                "Host running " + host.getOsGuess() + " with port " + port + " open"
            ));
        }
    }
    
    /**
     * Vérifie une règle de type "vendor_port".
     */
    private void checkVendorPortRule(AnomalyRule rule, EnhancedHost host, Map<Integer, ServiceInfo> services, List<Anomaly> anomalies) {
        if (host == null || services == null || services.isEmpty() || host.getVendor() == null) {
            return;
        }
        
        String vendor = (String) rule.getCriteria().get("vendor");
        int port = ((Number) rule.getCriteria().get("port")).intValue();
        
        if (host.getVendor().contains(vendor) && services.containsKey(port)) {
            anomalies.add(new Anomaly(
                rule.getId(),
                rule.getDescription(),
                rule.getSeverity(),
                "Host from vendor " + host.getVendor() + " with port " + port + " open"
            ));
        }
    }
    
    /**
     * Calcule un score de danger pour un hôte en fonction des anomalies détectées.
     *
     * @param anomalies Liste d'anomalies
     * @return Score de danger (0-100)
     */
    public int calculateDangerScore(List<Anomaly> anomalies) {
        if (anomalies == null || anomalies.isEmpty()) {
            return 0;
        }
        
        // Somme pondérée des sévérités
        int sum = 0;
        for (Anomaly anomaly : anomalies) {
            sum += anomaly.getSeverity();
        }
        
        // Normaliser entre 0 et 100
        return Math.min(100, (sum * 100) / (10 * anomalies.size()));
    }
    
    /**
     * Enrichit un hôte avec les informations d'anomalies.
     *
     * @param host Hôte à enrichir
     * @param services Services détectés sur l'hôte
     * @return Hôte enrichi avec score de danger
     */
    public EnhancedHost enrichHost(EnhancedHost host, Map<Integer, ServiceInfo> services) {
        if (host == null) {
            return null;
        }
        
        List<Anomaly> anomalies = analyzeHost(host, services);
        int dangerScore = calculateDangerScore(anomalies);
        
        // Ajouter les anomalies comme métadonnées
        EnhancedHost enriched = host.withEnhancements(
            host.getTtl(), host.getMacAddress(), host.getVendor(),
            host.getOsGuess(), host.getOsConfidence(), dangerScore,
            null
        );
        
        // Ajouter les détails des anomalies
        for (int i = 0; i < anomalies.size(); i++) {
            Anomaly anomaly = anomalies.get(i);
            enriched = enriched.withMetadata("anomaly_" + i, 
                anomaly.getRuleId() + ": " + anomaly.getDescription() + " (" + anomaly.getSeverity() + ")");
        }
        
        return enriched;
    }
}
