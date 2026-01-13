package com.aurora.security.antivirus;

import com.aurora.security.model.DetectionResult;

import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

public record FileScanner(HashService hashService, SignatureService signatures) {

    public FileScanner {
        Objects.requireNonNull(hashService);
        Objects.requireNonNull(signatures);
    }

    public List<DetectionResult> scanPaths(List<Path> roots,
                                           Set<Path> excludes,
                                           int maxThreads,
                                           Consumer<Path> onFile,
                                           Consumer<Integer> onProgress,
                                           Consumer<DetectionResult> onDetection,
                                           AtomicBoolean cancel) throws IOException, InterruptedException {
        List<Path> files = new ArrayList<>();
        for (Path root : roots) {
            if (cancel.get()) break;
            if (root == null) continue;
            if (!Files.exists(root)) continue;
            Files.walkFileTree(root, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                    if (cancel.get()) return FileVisitResult.TERMINATE;
                    for (Path ex : excludes) {
                        if (dir.startsWith(ex)) return FileVisitResult.SKIP_SUBTREE;
                    }
                    // Skip hidden/system dirs if possible
                    try {
                        if (Files.isHidden(dir)) return FileVisitResult.SKIP_SUBTREE;
                    } catch (IOException ignored) {}
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                    if (cancel.get()) return FileVisitResult.TERMINATE;
                    if (attrs.isRegularFile()) files.add(file);
                    return FileVisitResult.CONTINUE;
                }
            });
        }

        try (ExecutorService pool = Executors.newFixedThreadPool(Math.max(1, maxThreads))) {
            List<DetectionResult> detections = new CopyOnWriteArrayList<>();
            CountDownLatch latch = new CountDownLatch(files.size());
            for (Path f : files) {
                if (cancel.get()) break;
                pool.submit(() -> {
                    try {
                        if (cancel.get()) return;
                        if (onFile != null) onFile.accept(f);
                        String sha = hashService.sha256(f.toFile());
                        if (signatures.isMalicious(sha)) {
                            DetectionResult dr = new DetectionResult(f.toString(), sha, "KNOWN");
                            detections.add(dr);
                            if (onDetection != null) onDetection.accept(dr);
                        }
                    } catch (Exception ignored) {
                        // ignore unreadable files
                    } finally {
                        if (onProgress != null) onProgress.accept(1);
                        latch.countDown();
                    }
                });
            }
            latch.await();
            pool.shutdownNow();
            return new ArrayList<>(detections);
        }
    }
}
