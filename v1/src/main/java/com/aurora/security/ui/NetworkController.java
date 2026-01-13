package com.aurora.security.ui;

import com.aurora.security.model.EnhancedHost;
import com.aurora.security.model.PortScanResult;
import com.aurora.security.model.PortState;
import com.aurora.security.model.ScanConfig;
import com.aurora.security.network.*;
import com.aurora.security.utils.IPUtils;
import javafx.application.Platform;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleObjectProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.scene.control.cell.PropertyValueFactory;

import java.time.Duration;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

public class NetworkController {
    @FXML private Button btnScan;
    @FXML private Button btnStop;
    @FXML private Button btnScanPorts;
    @FXML private Button btnRefreshOui;
    @FXML private ProgressBar progressBar;
    @FXML private Label lblStatus;
    @FXML private TableView<EnhancedHost> tableHosts;
    @FXML private TableColumn<EnhancedHost, String> colIp;
    @FXML private TableColumn<EnhancedHost, String> colHostname;
    @FXML private TableColumn<EnhancedHost, String> colVendor;
    @FXML private TableColumn<EnhancedHost, String> colOs;
    @FXML private TableColumn<EnhancedHost, Integer> colRisk;
    @FXML private TextArea txtDetails;

    private final ObservableList<EnhancedHost> hosts = FXCollections.observableArrayList();
    private final AtomicBoolean cancelScan = new AtomicBoolean(false);
    private final Map<String, PortScanResult> portScanResults = new ConcurrentHashMap<>();
    private final Map<String, Map<Integer, ServiceFingerprint.ServiceInfo>> serviceResults = new ConcurrentHashMap<>();
    
    // Services
    private final OsFingerprint osFingerprint = new OsFingerprint();
    private final VendorResolver vendorResolver = new VendorResolver();
    private final ServiceFingerprint serviceFingerprint = new ServiceFingerprint();
    private final AnomalyEngine anomalyEngine = new AnomalyEngine();

    @FXML
    private void initialize() {
        // Configurer la TableView
        tableHosts.setItems(hosts);
        
        // Configurer les colonnes
        colIp.setCellValueFactory(data -> new SimpleStringProperty(data.getValue().getIp()));
        colHostname.setCellValueFactory(data -> new SimpleStringProperty(
                data.getValue().getHostname() != null ? data.getValue().getHostname() : ""));
        colVendor.setCellValueFactory(data -> new SimpleStringProperty(
                data.getValue().getVendor() != null ? data.getValue().getVendor() : ""));
        colOs.setCellValueFactory(data -> new SimpleStringProperty(
                data.getValue().getOsGuess() != null ? data.getValue().getOsGuess() : ""));
        colRisk.setCellValueFactory(data -> new SimpleObjectProperty<>(data.getValue().getDangerScore()));
        
        // Colorier les cellules de risque
        colRisk.setCellFactory(column -> new TableCell<EnhancedHost, Integer>() {
            @Override
            protected void updateItem(Integer item, boolean empty) {
                super.updateItem(item, empty);
                if (item == null || empty) {
                    setText(null);
                    setStyle("");
                } else {
                    setText(item.toString());
                    // Colorier selon le niveau de risque
                    if (item >= 80) {
                        setStyle("-fx-background-color: #ff5252;"); // Rouge
                    } else if (item >= 60) {
                        setStyle("-fx-background-color: #ffab40;"); // Orange
                    } else if (item >= 40) {
                        setStyle("-fx-background-color: #ffeb3b;"); // Jaune
                    } else if (item > 0) {
                        setStyle("-fx-background-color: #c8e6c9;"); // Vert clair
                    } else {
                        setStyle("");
                    }
                }
            }
        });
        
        // Sélection d'un hôte
        tableHosts.getSelectionModel().selectedItemProperty().addListener((obs, oldVal, newVal) -> {
            if (newVal != null) {
                showHostDetails(newVal);
            } else {
                txtDetails.clear();
            }
        });
        
        progressBar.setProgress(0);
        lblStatus.setText("Prêt.");
        txtDetails.setEditable(false);
    }

    @FXML
    private void onScanNetwork() {
        disableActions(true);
        btnStop.setDisable(false);
        hosts.clear();
        portScanResults.clear();
        serviceResults.clear();
        txtDetails.clear();
        progressBar.setProgress(0);
        cancelScan.set(false);
        
        lblStatus.setText("Détection de l'interface réseau...");
        
        ScanConfig cfg = ScanConfig.builder()
                .pingTimeoutMs(800)
                .maxThreadsPing(100)
                .build();
        NetworkAutoScanner scanner = new NetworkAutoScanner(cfg);

        AtomicInteger progressed = new AtomicInteger(0);
        
        Thread t = new Thread(() -> {
            try {
                // Récupérer l'interface réseau active
                IPUtils.NetworkInterfaceInfo netInfo = scanner.getActiveInterface();
                Platform.runLater(() -> lblStatus.setText(
                        "Scan réseau en cours sur " + netInfo.getIpv4Address() + "/" + netInfo.getPrefixLength() + 
                        " (" + netInfo.getNetworkAddress() + " - " + netInfo.getBroadcastAddress() + ")"));
                
                // Calculer le nombre total d'adresses à scanner
                int totalTmp = (int) Math.pow(2, 32 - netInfo.getPrefixLength()) - 2;
                final int total = Math.max(1, Math.min(totalTmp, 65534)); // Limiter pour éviter les très grands réseaux
                
                // Scanner le réseau
                List<EnhancedHost> result = scanner.scanNetwork(
                        cancelScan,
                        host -> {
                            // Enrichissement en arrière-plan (pas sur le thread UI), sans ping préalable pour ne pas ralentir le scan
                            EnhancedHost enrichedHost = vendorResolver.enrichHostWithFallback(host, false, false);
                            Platform.runLater(() -> {
                                hosts.add(enrichedHost);
                                lblStatus.setText(hosts.size() + " hôte(s) actif(s) trouvé(s)...");
                            });
                        },
                        step -> Platform.runLater(() -> {
                            int p = progressed.addAndGet(step);
                            progressBar.setProgress(Math.min(1.0, p / (double) total));
                        })
                );
                
                Platform.runLater(() -> lblStatus.setText("Scan terminé: " + result.size() + " hôte(s)."));
            } catch (Exception e) {
                Platform.runLater(() -> {
                    lblStatus.setText("Erreur: " + e.getMessage());
                    txtDetails.setText("Erreur détaillée:\n" + e.toString());
                });
            } finally {
                Platform.runLater(() -> {
                    disableActions(false);
                    btnStop.setDisable(true);
                });
            }
        }, "net-scan-thread");
        t.setDaemon(true);
        t.start();
    }
    
    @FXML
    private void onStopScan() {
        cancelScan.set(true);
        lblStatus.setText("Arrêt du scan en cours...");
        btnStop.setDisable(true);
    }

    @FXML
    private void onRefreshOui() {
        btnRefreshOui.setDisable(true);
        lblStatus.setText("Actualisation OUI en cours...");
        Thread t = new Thread(() -> {
            boolean ok = vendorResolver.refreshOuiFromNetwork();
            Platform.runLater(() -> {
                if (ok) {
                    lblStatus.setText("Base OUI actualisée.");
                } else {
                    lblStatus.setText("Échec d'actualisation OUI (hors-ligne ou source indisponible).");
                }
                btnRefreshOui.setDisable(false);
            });
        }, "oui-refresh-thread");
        t.setDaemon(true);
        t.start();
    }

    @FXML
    private void onScanPorts() {
        EnhancedHost selected = tableHosts.getSelectionModel().getSelectedItem();
        if (selected == null) {
            alertSelectionRequired();
            return;
        }
        
        disableActions(true);
        txtDetails.clear();
        lblStatus.setText("Scan des ports en cours sur " + selected.getIp() + "...");

        ScanConfig cfg = ScanConfig.builder()
                .portTimeoutMs(150)
                .maxThreadsPorts(200)
                .build();
        PortScanner portScanner = new PortScanner(cfg);

        Thread t = new Thread(() -> {
            try {
                // Scanner les ports
                PortScanResult portResult = portScanner.scanPorts(selected.getIp());
                portScanResults.put(selected.getIp(), portResult);
                
                // Détecter les services
                Map<Integer, ServiceFingerprint.ServiceInfo> services = 
                        serviceFingerprint.enrichPortScan(selected.getIp(), portResult);
                serviceResults.put(selected.getIp(), services);
                
                // Détecter l'OS à partir des ports ouverts
                EnhancedHost osEnriched = osFingerprint.fingerprint(selected, portResult);
                
                // Détecter les anomalies
                EnhancedHost finalHost = anomalyEngine.enrichHost(osEnriched, services);

                // Après le scan (qui a généré du trafic), réessayer de récupérer MAC/Vendor via ARP (sans reping)
                EnhancedHost finalWithVendor = vendorResolver.enrichHostWithFallback(finalHost, false, true);
                
                // Mettre à jour l'hôte dans la liste
                Platform.runLater(() -> {
                    int index = hosts.indexOf(selected);
                    if (index >= 0) {
                        hosts.set(index, finalWithVendor);
                        tableHosts.getSelectionModel().select(index);
                    }
                    
                    showHostDetails(finalWithVendor);
                    lblStatus.setText("Scan des ports terminé sur " + finalWithVendor.getIp() + 
                            ". OS détecté: " + (finalWithVendor.getOsGuess() != null ? finalWithVendor.getOsGuess() : "Unknown") +
                            ", Score de risque: " + finalWithVendor.getDangerScore());
                });
            } catch (InterruptedException e) {
                Platform.runLater(() -> lblStatus.setText("Scan des ports interrompu."));
                Thread.currentThread().interrupt();
            } catch (Exception e) {
                Platform.runLater(() -> {
                    lblStatus.setText("Erreur: " + e.getMessage());
                    txtDetails.setText("Erreur détaillée:\n" + e.toString());
                });
            } finally {
                Platform.runLater(() -> disableActions(false));
            }
        }, "port-scan-thread");
        t.setDaemon(true);
        t.start();
    }

    /**
     * Affiche les détails d'un hôte dans la zone de texte.
     *
     * @param host Hôte à afficher
     */
    private void showHostDetails(EnhancedHost host) {
        if (host == null) {
            txtDetails.clear();
            return;
        }
        
        StringBuilder sb = new StringBuilder();
        sb.append("Détails de l'hôte: ").append(host.getIp()).append("\n\n");
        
        // Informations de base
        sb.append("Hostname: ").append(host.getHostname() != null ? host.getHostname() : "n/a").append("\n");
        sb.append("RTT: ").append(host.getRttMillis()).append(" ms\n");
        sb.append("Découvert: ").append(host.getDiscoveredAt()).append("\n\n");
        
        // Informations enrichies
        sb.append("TTL: ").append(host.getTtl() != null ? host.getTtl() : "n/a").append("\n");
        sb.append("MAC: ").append(host.getMacAddress() != null ? host.getMacAddress() : "n/a").append("\n");
        sb.append("Fabricant: ").append(host.getVendor() != null ? host.getVendor() : "n/a").append("\n");
        sb.append("OS: ").append(host.getOsGuess() != null ? host.getOsGuess() : "n/a");
        if (host.getOsGuess() != null) {
            sb.append(" (confiance: ").append(String.format("%.1f", host.getOsConfidence() * 100)).append("%)");
        }
        sb.append("\n");
        sb.append("Score de risque: ").append(host.getDangerScore()).append("\n\n");
        
        // Anomalies
        boolean hasAnomalies = false;
        for (Map.Entry<String, String> entry : host.getMetadata().entrySet()) {
            if (entry.getKey().startsWith("anomaly_")) {
                if (!hasAnomalies) {
                    sb.append("Anomalies détectées:\n");
                    hasAnomalies = true;
                }
                sb.append("- ").append(entry.getValue()).append("\n");
            }
        }
        if (hasAnomalies) sb.append("\n");
        
        // Ports ouverts et services
        PortScanResult portScan = portScanResults.get(host.getIp());
        Map<Integer, ServiceFingerprint.ServiceInfo> services = serviceResults.get(host.getIp());
        
        if (portScan != null) {
            sb.append("Ports scannés: ").append(portScan.getPortStates().size()).append("\n");
            sb.append("Durée du scan: ").append(portScan.getDuration().toMillis()).append(" ms\n\n");
            
            // Ports ouverts
            List<Integer> openPorts = new ArrayList<>();
            for (Map.Entry<Integer, PortState> entry : portScan.getPortStates().entrySet()) {
                if (entry.getValue() == PortState.OPEN) {
                    openPorts.add(entry.getKey());
                }
            }
            
            if (!openPorts.isEmpty()) {
                Collections.sort(openPorts);
                sb.append("Ports ouverts (").append(openPorts.size()).append("):\n");
                
                for (Integer port : openPorts) {
                    sb.append("- ").append(port);
                    
                    // Ajouter les informations de service si disponibles
                    if (services != null && services.containsKey(port)) {
                        ServiceFingerprint.ServiceInfo info = services.get(port);
                        sb.append(" (").append(info.getServiceName()).append(")");
                        
                        if (info.getBanner() != null) {
                            sb.append(": ").append(info.getBanner());
                        }
                    }
                    
                    sb.append("\n");
                }
            } else {
                sb.append("Aucun port ouvert détecté.\n");
            }
            
            // Résumé
            long filtered = portScan.getPortStates().values().stream()
                    .filter(s -> s == PortState.FILTERED).count();
            long closed = portScan.getPortStates().values().stream()
                    .filter(s -> s == PortState.CLOSED).count();
            
            sb.append("\nRésumé: OPEN=").append(openPorts.size())
                    .append(", FILTERED=").append(filtered)
                    .append(", CLOSED=").append(closed).append("\n");
        } else {
            sb.append("Aucun scan de ports effectué. Utilisez le bouton 'Scanner Ports'.\n");
        }
        
        txtDetails.setText(sb.toString());
    }

    private void disableActions(boolean disable) {
        btnScan.setDisable(disable);
        btnScanPorts.setDisable(disable);
        btnRefreshOui.setDisable(disable);
    }

    private void alertSelectionRequired() {
        Alert a = new Alert(Alert.AlertType.INFORMATION);
        a.setTitle("Sélection requise");
        a.setHeaderText(null);
        a.setContentText("Veuillez sélectionner un hôte actif pour scanner les ports.");
        a.showAndWait();
    }
}
