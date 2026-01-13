package com.aurora.security.network;

import com.aurora.security.model.EnhancedHost;
import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;
import com.aurora.security.utils.ExecUtils;

import java.io.*;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Service de résolution des fabricants (vendors) à partir des adresses MAC.
 */
public class VendorResolver {

    private static final String DEFAULT_OUI_RESOURCE = "/oui.json";
    private static final String PRIMARY_OUI_URL = "https://www.wireshark.org/download/automated/data/manuf";
    private static final String SECONDARY_OUI_URL = "https://raw.githubusercontent.com/boundary/wireshark/master/manuf";
    private static final String TERTIARY_OUI_URL = "https://gitlab.com/wireshark/wireshark/-/raw/master/manuf";
    private static final String NMAP_OUI_URL = "https://raw.githubusercontent.com/nmap/nmap/master/nmap-mac-prefixes";
    private static final long DEFAULT_OUI_TTL_MS = 7L * 24 * 60 * 60 * 1000; // 7 jours
    private static final Path DEFAULT_CACHE_PATH = Paths.get(System.getProperty("user.home"), ".netguardian", "oui-cache.json");
    private final Map<String, String> ouiMap;
    private final Map<String, String> macCache = new ConcurrentHashMap<>();

    /**
     * Crée un résolveur de fabricants avec le fichier OUI par défaut.
     */
    public VendorResolver() {
        this(DEFAULT_OUI_RESOURCE);
    }

    /**
     * Crée un résolveur de fabricants avec un fichier OUI personnalisé.
     *
     * @param ouiResourcePath Chemin de la ressource OUI
     */
    public VendorResolver(String ouiResourcePath) {
        Map<String, String> loadedMap = null;
        // 1) Essayer cache disque si récent
        loadedMap = loadOuiFromCache(DEFAULT_CACHE_PATH, DEFAULT_OUI_TTL_MS);
        // 2) Essayer téléchargement si pas de cache valide
        if (loadedMap == null) {
            loadedMap = loadOuiFromUrls(List.of(PRIMARY_OUI_URL, SECONDARY_OUI_URL, TERTIARY_OUI_URL, NMAP_OUI_URL));
            if (loadedMap != null) {
                saveOuiToCache(DEFAULT_CACHE_PATH, loadedMap);
            }
        }
        // 3) Essayer ressource embarquée
        if (loadedMap == null) {
            loadedMap = loadOuiMap(ouiResourcePath);
        }
        // 4) Fallback minimal embarqué
        this.ouiMap = loadedMap != null ? loadedMap : createDefaultOuiMap();
    }

    /**
     * Charge la carte OUI depuis une ressource JSON.
     *
     * @param resourcePath Chemin de la ressource
     * @return Carte OUI ou null en cas d'erreur
     */
    private Map<String, String> loadOuiMap(String resourcePath) {
        try (InputStream is = getClass().getResourceAsStream(resourcePath)) {
            if (is == null) {
                System.err.println("Resource not found: " + resourcePath);
                return null;
            }
            
            try (InputStreamReader reader = new InputStreamReader(is, StandardCharsets.UTF_8)) {
                Type type = new TypeToken<Map<String, String>>() {}.getType();
                return new Gson().fromJson(reader, type);
            }
        } catch (Exception e) {
            System.err.println("Error loading OUI map: " + e.getMessage());
            return null;
        }
    }

    /**
     * Charge la carte OUI depuis un cache disque si celui-ci est récent.
     */
    private Map<String, String> loadOuiFromCache(Path cachePath, long maxAgeMs) {
        try {
            if (Files.exists(cachePath)) {
                long lastMod = Files.getLastModifiedTime(cachePath).toMillis();
                if (System.currentTimeMillis() - lastMod <= maxAgeMs) {
                    try (Reader r = new InputStreamReader(Files.newInputStream(cachePath), StandardCharsets.UTF_8)) {
                        Type type = new TypeToken<Map<String, String>>(){}.getType();
                        Map<String, String> map = new Gson().fromJson(r, type);
                        if (map != null && !map.isEmpty()) return map;
                    }
                }
            }
        } catch (Exception e) {
            System.err.println("Error loading OUI cache: " + e.getClass().getSimpleName() + ": " + e.getMessage());
            // Cache corrompu: le supprimer pour forcer un refresh propre au prochain essai
            try { Files.deleteIfExists(cachePath); } catch (IOException ignore) {}
        }
        return null;
    }

    /**
     * Sauvegarde la carte OUI dans le cache disque.
     */
    private void saveOuiToCache(Path cachePath, Map<String, String> map) {
        try {
            Files.createDirectories(cachePath.getParent());
            Path tmp = cachePath.resolveSibling(cachePath.getFileName() + ".tmp");
            try (Writer w = new OutputStreamWriter(Files.newOutputStream(tmp), StandardCharsets.UTF_8)) {
                new Gson().toJson(map, w);
            }
            // Remplacement atomique dans la mesure du possible
            try {
                Files.move(tmp, cachePath, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (IOException ex) {
                // Fallback sans ATOMIC_MOVE sur FS ne le supportant pas
                Files.move(tmp, cachePath, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (Exception e) {
            System.err.println("Error saving OUI cache: " + e.getMessage());
        }
    }

    /**
     * Télécharge et parse le fichier manuf de Wireshark.
     */
    private Map<String, String> loadOuiFromUrl(String urlStr) {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(urlStr);
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(4000);
            conn.setReadTimeout(6000);
            conn.setRequestProperty("User-Agent", "NetGuardian/1.0");
            int code = conn.getResponseCode();
            if (code != 200) {
                System.err.println("OUI HTTP error: " + code + " from " + urlStr);
                return null;
            }
            try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                Map<String, String> out = new HashMap<>();
                String line;
                while ((line = br.readLine()) != null) {
                    line = line.trim();
                    if (line.isEmpty() || line.startsWith("#")) continue;
                    // Formats typiques:
                    // Wireshark manuf:  FC:FB:FB\tApple, Inc.
                    // Nmap prefixes:    FC:FB:FB Apple, Inc.
                    String[] parts = line.split("\\s+", 2);
                    if (parts.length < 2) continue;
                    String prefix = parts[0].toUpperCase(Locale.ROOT);
                    // Normaliser le préfixe en XX:XX:XX
                    prefix = prefix.replace('-', ':');
                    if (prefix.length() >= 8) prefix = prefix.substring(0, 8);
                    String vendor = parts[1].trim();
                    // Retirer commentaires inline
                    int hash = vendor.indexOf('#');
                    if (hash >= 0) vendor = vendor.substring(0, hash).trim();
                    if (prefix.matches("[0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2}") && !vendor.isEmpty()) {
                        out.put(prefix, vendor);
                    }
                }
                return out.isEmpty() ? null : out;
            }
        } catch (Exception e) {
            System.err.println("Error downloading OUI: " + e.getMessage());
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private Map<String, String> loadOuiFromUrls(List<String> urls) {
        for (String u : urls) {
            Map<String, String> map = loadOuiFromUrl(u);
            if (map != null && !map.isEmpty()) {
                return map;
            }
        }
        return null;
    }

    /**
     * Crée une carte OUI par défaut avec quelques fabricants courants.
     *
     * @return Carte OUI par défaut
     */
    private Map<String, String> createDefaultOuiMap() {
        Map<String, String> defaultMap = new HashMap<>();
        defaultMap.put("00:1A:11", "Google");
        defaultMap.put("00:1A:79", "Apple");
        defaultMap.put("00:50:56", "VMware");
        defaultMap.put("00:1A:A0", "Dell");
        defaultMap.put("00:25:90", "Cisco");
        defaultMap.put("00:0C:29", "VMware");
        defaultMap.put("00:1B:44", "SanDisk");
        defaultMap.put("00:13:3B", "Speed Dragon");
        defaultMap.put("00:0F:00", "Legrand");
        defaultMap.put("00:0E:8F", "Sercomm");
        defaultMap.put("00:18:4D", "Netgear");
        defaultMap.put("00:90:FB", "Portwell");
        defaultMap.put("00:1C:14", "VMware");
        defaultMap.put("00:15:5D", "Microsoft");
        defaultMap.put("00:0D:3A", "Microsoft");
        defaultMap.put("00:50:F2", "Microsoft");
        defaultMap.put("00:12:17", "Cisco-Linksys");
        defaultMap.put("00:1A:70", "Cisco-Linksys");
        defaultMap.put("00:14:22", "Dell");
        defaultMap.put("00:60:52", "Realtek");
        defaultMap.put("00:E0:4C", "Realtek");
        defaultMap.put("00:0C:6E", "ASUSTek");
        defaultMap.put("00:1F:C6", "ASUSTek");
        defaultMap.put("00:22:15", "ASUSTek");
        defaultMap.put("00:15:E9", "D-Link");
        defaultMap.put("00:17:9A", "D-Link");
        defaultMap.put("00:1E:58", "D-Link");
        defaultMap.put("00:21:91", "D-Link");
        defaultMap.put("00:26:5A", "D-Link");
        defaultMap.put("00:0F:66", "Cisco-Linksys");
        defaultMap.put("00:13:10", "Cisco-Linksys");
        defaultMap.put("00:18:F8", "Cisco-Linksys");
        defaultMap.put("00:25:9C", "Cisco-Linksys");
        defaultMap.put("AC:F1:DF", "D-Link");
        defaultMap.put("C8:BE:19", "D-Link");
        defaultMap.put("FC:75:16", "D-Link");
        defaultMap.put("28:C6:8E", "Netgear");
        defaultMap.put("C4:04:15", "Netgear");
        defaultMap.put("F8:73:94", "Netgear");
        return defaultMap;
    }

    /**
     * Normalise une adresse MAC en format standard (XX:XX:XX:XX:XX:XX).
     *
     * @param mac Adresse MAC à normaliser
     * @return Adresse MAC normalisée ou null si invalide
     */
    public String normalizeMac(String mac) {
        if (mac == null || mac.isBlank()) {
            return null;
        }
        
        // Supprimer tous les séparateurs et espaces
        String cleanMac = mac.replaceAll("[^0-9a-fA-F]", "").toUpperCase();
        
        // Vérifier la longueur
        if (cleanMac.length() != 12) {
            return null;
        }
        
        // Reformater avec des ":"
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < cleanMac.length(); i += 2) {
            if (i > 0) sb.append(":");
            sb.append(cleanMac.substring(i, i + 2));
        }
        
        return sb.toString();
    }

    /**
     * Extrait l'OUI (3 premiers octets) d'une adresse MAC.
     *
     * @param mac Adresse MAC normalisée
     * @return OUI ou null si l'adresse MAC est invalide
     */
    public String extractOui(String mac) {
        if (mac == null || mac.length() < 8) {
            return null;
        }
        return mac.substring(0, 8);
    }

    /**
     * Résout le fabricant à partir d'une adresse MAC.
     *
     * @param mac Adresse MAC (format quelconque)
     * @return Nom du fabricant ou "Unknown" si non trouvé
     */
    public String resolveVendor(String mac) {
        if (mac == null) {
            return "Unknown";
        }
        
        // Vérifier le cache
        if (macCache.containsKey(mac)) {
            return macCache.get(mac);
        }
        
        String normalizedMac = normalizeMac(mac);
        if (normalizedMac == null) {
            return "Unknown";
        }
        
        String oui = extractOui(normalizedMac);
        if (oui == null) {
            return "Unknown";
        }
        
        String vendor = ouiMap.getOrDefault(oui, "Unknown");
        
        // Mettre en cache
        macCache.put(mac, vendor);
        
        return vendor;
    }

    /**
     * Exécute la commande ARP pour récupérer les adresses MAC du réseau.
     *
     * @return Carte des adresses IP vers adresses MAC
     */
    public Map<String, String> getArpTable() {
        Map<String, String> arpTable = new HashMap<>();
        String os = System.getProperty("os.name").toLowerCase();
        if (os.contains("win")) {
            // 1) arp -a
            try {
                Process p1 = new ProcessBuilder("cmd.exe", "/c", "arp -a").redirectErrorStream(true).start();
                try {
                    if (!p1.waitFor(1500, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                        p1.destroyForcibly();
                    }
                } catch (InterruptedException ie) {
                    p1.destroyForcibly();
                    Thread.currentThread().interrupt();
                }
                Pattern patArp = Pattern.compile("(\\d+\\.\\d+\\.\\d+\\.\\d+)\\s+([0-9A-Fa-f-]{11,})");
                try (BufferedReader r = new BufferedReader(new InputStreamReader(p1.getInputStream()))) {
                    String line;
                    while ((line = r.readLine()) != null) {
                        Matcher m = patArp.matcher(line);
                        if (m.find()) arpTable.put(m.group(1), m.group(2));
                    }
                }
            } catch (Exception e) {
                System.err.println("Error getting ARP table (arp -a): " + e.getClass().getSimpleName());
            }
            // 2) netsh neighbors (fallback complémentaire)
            try {
                Process p2 = new ProcessBuilder("cmd.exe", "/c", "netsh interface ip show neighbors").redirectErrorStream(true).start();
                try {
                    if (!p2.waitFor(1500, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                        p2.destroyForcibly();
                    }
                } catch (InterruptedException ie) {
                    p2.destroyForcibly();
                    Thread.currentThread().interrupt();
                }
                Pattern patNeigh = Pattern.compile("(\\d+\\.\\d+\\.\\d+\\.\\d+)\\s+([0-9A-Fa-f-]{11,})");
                try (BufferedReader r2 = new BufferedReader(new InputStreamReader(p2.getInputStream()))) {
                    String line;
                    while ((line = r2.readLine()) != null) {
                        Matcher m = patNeigh.matcher(line);
                        if (m.find()) arpTable.putIfAbsent(m.group(1), m.group(2));
                    }
                }
            } catch (Exception e) {
                System.err.println("Error getting ARP table (netsh neighbors): " + e.getClass().getSimpleName());
            }
        } else if (os.contains("mac")) {
            try {
                Process p = new ProcessBuilder("/bin/sh", "-c", "arp -a").redirectErrorStream(true).start();
                try {
                    if (!p.waitFor(1500, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                        p.destroyForcibly();
                    }
                } catch (InterruptedException ie) {
                    p.destroyForcibly();
                    Thread.currentThread().interrupt();
                }
                Pattern pattern = Pattern.compile("\\((\\d+\\.\\d+\\.\\d+\\.\\d+)\\) at ([0-9a-f:]+)");
                try (BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        Matcher matcher = pattern.matcher(line);
                        if (matcher.find()) arpTable.put(matcher.group(1), matcher.group(2));
                    }
                }
            } catch (Exception e) {
                System.err.println("Error getting ARP table (macOS arp -a): " + e.getClass().getSimpleName());
            }
        } else {
            try {
                Process p = new ProcessBuilder("/bin/sh", "-c", "ip neigh").redirectErrorStream(true).start();
                try {
                    if (!p.waitFor(1500, java.util.concurrent.TimeUnit.MILLISECONDS)) {
                        p.destroyForcibly();
                    }
                } catch (InterruptedException ie) {
                    p.destroyForcibly();
                    Thread.currentThread().interrupt();
                }
                Pattern pattern = Pattern.compile("(\\d+\\.\\d+\\.\\d+\\.\\d+).+?([0-9a-f:]+)");
                try (BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        Matcher matcher = pattern.matcher(line);
                        if (matcher.find()) arpTable.put(matcher.group(1), matcher.group(2));
                    }
                }
            } catch (Exception e) {
                System.err.println("Error getting ARP table (ip neigh): " + e.getClass().getSimpleName());
            }
        }
        return arpTable;
    }

    /**
     * Tentative ciblée pour une IP spécifique via commandes plateforme.
     */
    private String probeMacForIp(String ip) {
        String os = System.getProperty("os.name").toLowerCase();
        try {
            if (os.contains("win")) {
                // netsh neighbors et filtrage par IP
                Process p = new ProcessBuilder("cmd.exe", "/c", "netsh interface ip show neighbors").redirectErrorStream(true).start();
                p.waitFor();
                Pattern pat = Pattern.compile("(^|\\s)" + Pattern.quote(ip) + "\\s+([0-9A-Fa-f-]{11,})");
                try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        Matcher m = pat.matcher(line);
                        if (m.find()) return m.group(2);
                    }
                }
                // arp -a puis filtrage
                Process p2 = new ProcessBuilder("cmd.exe", "/c", "arp -a").redirectErrorStream(true).start();
                p2.waitFor();
                Pattern patArp = Pattern.compile(Pattern.quote(ip) + "\\s+([0-9A-Fa-f-]{11,})");
                try (BufferedReader br2 = new BufferedReader(new InputStreamReader(p2.getInputStream()))) {
                    String line;
                    while ((line = br2.readLine()) != null) {
                        Matcher m2 = patArp.matcher(line);
                        if (m2.find()) return m2.group(1);
                    }
                }
                // nbtstat -A <ip> (peut retourner "MAC Address = xx-xx-xx-xx-xx-xx") si NetBIOS accessible
                try {
                    Process p3 = new ProcessBuilder("cmd.exe", "/c", "nbtstat -A " + ip).redirectErrorStream(true).start();
                    p3.waitFor();
                    Pattern patNbt = Pattern.compile("MAC Address\\s*=\\s*([0-9A-Fa-f-]{11,})");
                    try (BufferedReader br3 = new BufferedReader(new InputStreamReader(p3.getInputStream()))) {
                        String line;
                        while ((line = br3.readLine()) != null) {
                            Matcher m3 = patNbt.matcher(line);
                            if (m3.find()) return m3.group(1);
                        }
                    }
                } catch (Exception ignore) {}
            } else if (os.contains("mac")) {
                Process p = new ProcessBuilder("/bin/sh", "-c", "arp " + ip).redirectErrorStream(true).start();
                p.waitFor();
                Pattern pattern = Pattern.compile(" at ([0-9a-f:]+) ");
                try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                    String line = br.readLine();
                    if (line != null) {
                        Matcher m = pattern.matcher(line);
                        if (m.find()) return m.group(1);
                    }
                }
            } else {
                Process p = new ProcessBuilder("/bin/sh", "-c", "ip neigh show " + ip).redirectErrorStream(true).start();
                p.waitFor();
                Pattern pattern = Pattern.compile("lladdr\\s+([0-9a-f:]+)");
                try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                    String line = br.readLine();
                    if (line != null) {
                        Matcher m = pattern.matcher(line);
                        if (m.find()) return m.group(1);
                    }
                }
            }
        } catch (Exception ignore) {}
        return null;
    }

    /**
     * Enrichit un hôte avec les informations de fabricant en utilisant une table ARP fournie (ou récupérée).
     * Préserve les champs existants et n'ajoute que MAC/Vendor si disponibles.
     *
     * @param host Hôte à enrichir
     * @param arpTable Table ARP optionnelle; si null, elle sera récupérée
     * @return Hôte enrichi (ou l'hôte d'origine si aucune MAC trouvée)
     */
    public EnhancedHost enrichHost(EnhancedHost host, Map<String, String> arpTable) {
        if (host == null) return null;
        // Déjà une MAC connue -> juste résoudre le vendor
        if (host.getMacAddress() != null && !host.getMacAddress().isBlank()) {
            String vendor = resolveVendor(host.getMacAddress());
            return host.withEnhancements(
                    host.getTtl(), host.getMacAddress(), vendor,
                    host.getOsGuess(), host.getOsConfidence(), host.getDangerScore(),
                    null
            );
        }
        Map<String, String> table = arpTable != null ? arpTable : getArpTable();
        String mac = table.get(host.getIp());
        if (mac != null) {
            String normalizedMac = normalizeMac(mac);
            String vendor = resolveVendor(normalizedMac);
            return host.withEnhancements(
                    host.getTtl(), normalizedMac, vendor,
                    host.getOsGuess(), host.getOsConfidence(), host.getDangerScore(),
                    null
            );
        }
        return host;
    }

    /**
     * Enrichit une liste d'hôtes avec les informations de fabricant.
     *
     * @param hosts Liste d'hôtes à enrichir
     * @return Liste d'hôtes enrichis
     */
    public List<EnhancedHost> enrichHosts(List<EnhancedHost> hosts) {
        if (hosts == null || hosts.isEmpty()) {
            return Collections.emptyList();
        }
        
        // Récupérer la table ARP une seule fois pour tous les hôtes
        Map<String, String> arpTable = getArpTable();
        
        List<EnhancedHost> enrichedHosts = new ArrayList<>(hosts.size());
        for (EnhancedHost host : hosts) {
            enrichedHosts.add(enrichHost(host, arpTable));
        }
        
        return enrichedHosts;
    }

    /**
     * Force un rafraîchissement de la base OUI depuis Internet et met à jour le cache disque.
     * @return true si un nouveau jeu OUI a été chargé
     */
    public boolean refreshOuiFromNetwork() {
        Map<String, String> fresh = loadOuiFromUrls(List.of(PRIMARY_OUI_URL, SECONDARY_OUI_URL, TERTIARY_OUI_URL, NMAP_OUI_URL));
        if (fresh != null && !fresh.isEmpty()) {
            synchronized (ouiMap) {
                ouiMap.clear();
                ouiMap.putAll(fresh);
            }
            saveOuiToCache(DEFAULT_CACHE_PATH, fresh);
            return true;
        }
        return false;
    }

    public String getMacForIp(String ip, boolean tryPing) {
        if (tryPing) {
            ExecUtils.pingReachable(ip, 500);
        }
        // 1) Table ARP globale
        Map<String, String> table = getArpTable();
        String mac = table.get(ip);
        // 2) Tentative ciblée si manquante
        if (mac == null) mac = probeMacForIp(ip);
        if (mac == null) return null;
        return normalizeMac(mac);
    }

    public String getOuiForIp(String ip, boolean tryPing) {
        String mac = getMacForIp(ip, tryPing);
        if (mac == null) return null;
        return extractOui(mac);
    }

    public boolean isHpOui(String oui) {
        if (oui == null) return false;
        String vendor = ouiMap.get(oui);
        if (vendor == null) return false;
        String v = vendor.toLowerCase();
        return v.contains("hp") || v.contains("hewlett packard");
    }

    public boolean isHpDeviceIp(String ip, boolean tryPing) {
        String oui = getOuiForIp(ip, tryPing);
        return isHpOui(oui);
    }

    /**
     * Résout le fabricant pour une IP en utilisant ARP, avec fallback réseau optionnel.
     * 1) Récupère la MAC via ARP (ping optionnel)
     * 2) Cherche l'OUI dans la carte courante (oui.json / cache)
     * 3) Si inconnu et networkFallback = true, rafraîchit depuis Internet puis réessaie
     * @return Vendor ou "Unknown"
     */
    public String resolveVendorForIp(String ip, boolean tryPing, boolean networkFallback) {
        String mac = getMacForIp(ip, tryPing);
        if (mac == null) return "Unknown";
        String vendor = resolveVendor(mac);
        if ((vendor == null || "Unknown".equals(vendor)) && networkFallback) {
            boolean refreshed = refreshOuiFromNetwork();
            if (refreshed) {
                vendor = resolveVendor(mac);
            }
        }
        return vendor == null ? "Unknown" : vendor;
    }

    /**
     * Enrichit un hôte avec vendor en appliquant la stratégie locale puis fallback réseau.
     */
    public EnhancedHost enrichHostWithFallback(EnhancedHost host, boolean tryPing, boolean networkFallback) {
        if (host == null) return null;
        // Préserver MAC si déjà connue, sinon tenter ARP
        String mac = host.getMacAddress();
        if (mac == null || mac.isBlank()) {
            mac = getMacForIp(host.getIp(), tryPing);
        }
        String vendor = mac != null ? resolveVendor(mac) : "Unknown";
        if ((vendor == null || "Unknown".equals(vendor)) && networkFallback) {
            boolean refreshed = refreshOuiFromNetwork();
            if (refreshed && mac != null) {
                vendor = resolveVendor(mac);
            }
        }
        if (mac == null && vendor == null) return host;
        return host.withEnhancements(host.getTtl(), mac, vendor, host.getOsGuess(), host.getOsConfidence(), host.getDangerScore(), null);
    }
}
