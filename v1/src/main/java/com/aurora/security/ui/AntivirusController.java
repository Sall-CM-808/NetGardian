package com.aurora.security.ui;

import com.aurora.security.antivirus.FileScanner;
import com.aurora.security.antivirus.HashService;
import com.aurora.security.antivirus.SignatureService;
import com.aurora.security.model.DetectionResult;
import javafx.application.Platform;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.fxml.FXML;
import javafx.scene.control.*;
import javafx.stage.DirectoryChooser;
import javafx.stage.Window;

import java.io.File;
import java.nio.file.FileSystems;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.atomic.AtomicBoolean;

public class AntivirusController {
    @FXML private Button btnChooseFolder;
    @FXML private Button btnScanFullPC;
    @FXML private ProgressBar progressBar;
    @FXML private Label lblStatus;
    @FXML private ListView<String> scanResults;

    private final ObservableList<String> results = FXCollections.observableArrayList();

    private final HashService hashService = new HashService();
    private final SignatureService signatureService = new SignatureService();
    private final FileScanner fileScanner = new FileScanner(hashService, signatureService);

    @FXML
    private void initialize() {
        scanResults.setItems(results);
        progressBar.setProgress(0);
        lblStatus.setText("Prêt.");
    }

    @FXML
    private void onChooseFolder() {
        Window w = btnChooseFolder.getScene().getWindow();
        DirectoryChooser chooser = new DirectoryChooser();
        chooser.setTitle("Choisir un dossier à analyser");
        File dir = chooser.showDialog(w);
        if (dir == null) return;
        runScan(List.of(dir.toPath()), defaultExclusions(), "Scan dossier: " + dir.getAbsolutePath());
    }

    @FXML
    private void onScanFullPC() {
        List<Path> roots = new ArrayList<>();
        for (Path root : FileSystems.getDefault().getRootDirectories()) {
            roots.add(root);
        }
        runScan(roots, defaultExclusions(), "Scan complet du PC");
    }

    private void runScan(List<Path> roots, Set<Path> excludes, String title) {
        disableActions(true);
        results.clear();
        lblStatus.setText(title + " en cours...");
        progressBar.setProgress(-1); // indéterminé
        AtomicBoolean cancel = new AtomicBoolean(false);

        Thread t = new Thread(() -> {
            try {
                List<DetectionResult> detections = fileScanner.scanPaths(
                        roots,
                        excludes,
                        Math.max(2, Runtime.getRuntime().availableProcessors() * 2),
                        // onFile
                        p -> {},
                        // onProgress
                        step -> {},
                        // onDetection
                        det -> Platform.runLater(() -> results.add(det.toString())),
                        cancel
                );
                Platform.runLater(() -> {
                    long count = detections.size();
                    progressBar.setProgress(1.0);
                    lblStatus.setText(title + " terminé. Détections: " + count);
                });
            } catch (Exception e) {
                Platform.runLater(() -> lblStatus.setText("Erreur: " + e.getMessage()));
            } finally {
                Platform.runLater(() -> disableActions(false));
            }
        }, "av-scan-thread");
        t.setDaemon(true);
        t.start();
    }

    private Set<Path> defaultExclusions() {
        Set<Path> ex = new HashSet<>();
        // Exclusions fréquentes Windows
        addIfExists(ex, "C:/Windows");
        addIfExists(ex, "C:/Program Files");
        addIfExists(ex, "C:/Program Files (x86)");
        addIfExists(ex, System.getProperty("java.io.tmpdir"));
        // Utilisateur: caches courants
        String userHome = System.getProperty("user.home");
        if (userHome != null) {
            addIfExists(ex, userHome + "/AppData/Local/Temp");
            addIfExists(ex, userHome + "/AppData/Local/Packages");
            addIfExists(ex, userHome + "/AppData/Local/Cache");
            addIfExists(ex, userHome + "/AppData/Local/Google/Chrome/User Data/Default/Cache");
        }
        return ex;
    }

    private void addIfExists(Set<Path> set, String pathStr) {
        if (pathStr == null) return;
        Path p = Path.of(pathStr);
        if (p.toFile().exists()) set.add(p);
    }

    private void disableActions(boolean disable) {
        btnChooseFolder.setDisable(disable);
        btnScanFullPC.setDisable(disable);
    }
}
