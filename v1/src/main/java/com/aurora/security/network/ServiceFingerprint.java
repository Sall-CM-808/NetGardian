package com.aurora.security.network;

import com.aurora.security.model.PortScanResult;
import com.aurora.security.model.PortState;
import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Type;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

/**
 * Service de détection des bannières et services sur les ports ouverts.
 */
public class ServiceFingerprint {

    private static final String DEFAULT_SERVICES_RESOURCE = "/services.json";
    private static final int DEFAULT_BANNER_TIMEOUT_MS = 200;
    private static final int DEFAULT_MAX_THREADS = 20;
    
    private final Map<Integer, String> servicesMap;
    private final int bannerTimeoutMs;
    private final int maxThreads;

    /**
     * Résultat de la détection de service sur un port.
     */
    public static class ServiceInfo {
        private final int port;
        private final String serviceName;
        private final String banner;
        private final String protocol;

        public ServiceInfo(int port, String serviceName, String banner, String protocol) {
            this.port = port;
            this.serviceName = serviceName;
            this.banner = banner;
            this.protocol = protocol;
        }

        public int getPort() {
            return port;
        }

        public String getServiceName() {
            return serviceName;
        }

        public String getBanner() {
            return banner;
        }

        public String getProtocol() {
            return protocol;
        }
    }

    /**
     * Crée un service de détection de bannières avec les paramètres par défaut.
     */
    public ServiceFingerprint() {
        this(DEFAULT_SERVICES_RESOURCE, DEFAULT_BANNER_TIMEOUT_MS, DEFAULT_MAX_THREADS);
    }

    /**
     * Crée un service de détection de bannières avec des paramètres personnalisés.
     *
     * @param servicesResourcePath Chemin de la ressource services
     * @param bannerTimeoutMs Timeout pour la récupération des bannières
     * @param maxThreads Nombre maximum de threads pour la détection
     */
    public ServiceFingerprint(String servicesResourcePath, int bannerTimeoutMs, int maxThreads) {
        Map<Integer, String> loadedMap = loadServicesMap(servicesResourcePath);
        this.servicesMap = loadedMap != null ? loadedMap : createDefaultServicesMap();
        this.bannerTimeoutMs = bannerTimeoutMs;
        this.maxThreads = maxThreads;
    }

    /**
     * Charge la carte des services depuis une ressource JSON.
     *
     * @param resourcePath Chemin de la ressource
     * @return Carte des services ou null en cas d'erreur
     */
    private Map<Integer, String> loadServicesMap(String resourcePath) {
        try (InputStream is = getClass().getResourceAsStream(resourcePath)) {
            if (is == null) {
                System.err.println("Resource not found: " + resourcePath);
                return null;
            }
            
            try (InputStreamReader reader = new InputStreamReader(is, StandardCharsets.UTF_8)) {
                Type type = new TypeToken<Map<String, String>>() {}.getType();
                Map<String, String> stringMap = new Gson().fromJson(reader, type);
                
                Map<Integer, String> result = new HashMap<>();
                for (Map.Entry<String, String> entry : stringMap.entrySet()) {
                    try {
                        int port = Integer.parseInt(entry.getKey());
                        result.put(port, entry.getValue());
                    } catch (NumberFormatException e) {
                        // Ignorer les entrées non numériques
                    }
                }
                
                return result;
            }
        } catch (Exception e) {
            System.err.println("Error loading services map: " + e.getMessage());
            return null;
        }
    }

    /**
     * Crée une carte des services par défaut avec les services courants.
     *
     * @return Carte des services par défaut
     */
    private Map<Integer, String> createDefaultServicesMap() {
        Map<Integer, String> defaultMap = new HashMap<>();
        defaultMap.put(21, "FTP");
        defaultMap.put(22, "SSH");
        defaultMap.put(23, "Telnet");
        defaultMap.put(25, "SMTP");
        defaultMap.put(53, "DNS");
        defaultMap.put(80, "HTTP");
        defaultMap.put(110, "POP3");
        defaultMap.put(111, "RPC");
        defaultMap.put(135, "MSRPC");
        defaultMap.put(139, "NetBIOS");
        defaultMap.put(143, "IMAP");
        defaultMap.put(443, "HTTPS");
        defaultMap.put(445, "SMB");
        defaultMap.put(993, "IMAPS");
        defaultMap.put(995, "POP3S");
        defaultMap.put(1433, "MSSQL");
        defaultMap.put(1521, "Oracle");
        defaultMap.put(3306, "MySQL");
        defaultMap.put(3389, "RDP");
        defaultMap.put(5432, "PostgreSQL");
        defaultMap.put(5900, "VNC");
        defaultMap.put(8080, "HTTP-Proxy");
        defaultMap.put(8443, "HTTPS-Alt");
        return defaultMap;
    }

    /**
     * Récupère la bannière d'un service sur un port ouvert.
     *
     * @param ip Adresse IP
     * @param port Numéro de port
     * @return Bannière ou null si non disponible
     */
    public String getBanner(String ip, int port) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(ip, port), bannerTimeoutMs);
            socket.setSoTimeout(bannerTimeoutMs);
            
            // Envoyer des données spécifiques selon le port
            if (port == 80 || port == 8080 || port == 443 || port == 8443) {
                // HTTP(S)
                String request = "HEAD / HTTP/1.0\r\nHost: " + ip + "\r\n\r\n";
                socket.getOutputStream().write(request.getBytes(StandardCharsets.UTF_8));
            } else if (port == 25 || port == 587) {
                // SMTP - ne rien envoyer, attendre la bannière
            } else if (port == 22) {
                // SSH - ne rien envoyer, attendre la bannière
            } else if (port == 21) {
                // FTP - ne rien envoyer, attendre la bannière
            }
            
            // Lire la réponse
            byte[] buffer = new byte[1024];
            int bytesRead = socket.getInputStream().read(buffer, 0, buffer.length);
            
            if (bytesRead > 0) {
                String banner = new String(buffer, 0, bytesRead, StandardCharsets.UTF_8)
                    .replaceAll("[\\r\\n]+", " ")
                    .trim();
                
                return banner.length() > 0 ? banner : null;
            }
            
            return null;
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * Détecte le service sur un port ouvert.
     *
     * @param ip Adresse IP
     * @param port Numéro de port
     * @return Information sur le service
     */
    public ServiceInfo detectService(String ip, int port) {
        String serviceName = servicesMap.getOrDefault(port, "unknown");
        String banner = getBanner(ip, port);
        String protocol = guessProtocol(port, banner);
        
        return new ServiceInfo(port, serviceName, banner, protocol);
    }

    /**
     * Devine le protocole à partir du port et de la bannière.
     *
     * @param port Numéro de port
     * @param banner Bannière (peut être null)
     * @return Protocole deviné
     */
    private String guessProtocol(int port, String banner) {
        if (banner == null) {
            return "tcp";
        }
        
        // HTTP
        if (banner.startsWith("HTTP/") || banner.contains("Server:")) {
            return "http";
        }
        
        // SSH
        if (banner.contains("SSH") || banner.contains("OpenSSH")) {
            return "ssh";
        }
        
        // SMTP
        if (banner.contains("SMTP") || banner.contains("220 ") || banner.contains("mail")) {
            return "smtp";
        }
        
        // FTP
        if (banner.contains("FTP") || banner.contains("220 ") || banner.contains("FileZilla")) {
            return "ftp";
        }
        
        // Telnet
        if (port == 23) {
            return "telnet";
        }
        
        // MySQL
        if (port == 3306 || banner.contains("mysql")) {
            return "mysql";
        }
        
        // PostgreSQL
        if (port == 5432 || banner.contains("postgres")) {
            return "postgresql";
        }
        
        // RDP
        if (port == 3389) {
            return "rdp";
        }
        
        return "tcp";
    }

    /**
     * Enrichit un résultat de scan de ports avec les informations de service.
     *
     * @param ip Adresse IP
     * @param portScan Résultat du scan de ports
     * @return Carte des ports vers informations de service
     */
    public Map<Integer, ServiceInfo> enrichPortScan(String ip, PortScanResult portScan) {
        if (portScan == null) {
            return Collections.emptyMap();
        }
        
        // Récupérer les ports ouverts
        List<Integer> openPorts = new ArrayList<>();
        for (Map.Entry<Integer, PortState> entry : portScan.getPortStates().entrySet()) {
            if (entry.getValue() == PortState.OPEN) {
                openPorts.add(entry.getKey());
            }
        }
        
        if (openPorts.isEmpty()) {
            return Collections.emptyMap();
        }
        
        // Détecter les services en parallèle
        Map<Integer, ServiceInfo> result = new ConcurrentHashMap<>();
        ExecutorService executor = Executors.newFixedThreadPool(Math.min(maxThreads, openPorts.size()));
        List<Future<?>> futures = new ArrayList<>();
        
        for (Integer port : openPorts) {
            futures.add(executor.submit(() -> {
                ServiceInfo info = detectService(ip, port);
                result.put(port, info);
            }));
        }
        
        // Attendre la fin des détections
        for (Future<?> future : futures) {
            try {
                future.get(bannerTimeoutMs * 2, TimeUnit.MILLISECONDS);
            } catch (Exception e) {
                // Ignorer les timeouts
            }
        }
        
        executor.shutdownNow();
        
        return result;
    }
}
