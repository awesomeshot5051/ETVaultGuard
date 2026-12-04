// FolderScanner.java (Core scanning logic only - reusable)
package net.englandtechnologies.vaultApp.files;

import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.AppErrors;
import net.englandtechnologies.vaultApp.ui.Icons;


import java.io.*;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.function.*;
import java.util.stream.*;

public class FolderScanner {
    private static final int PROCESSOR_COUNT = Runtime.getRuntime().availableProcessors();

    private ExecutorService folderScanExecutor;
    private ForkJoinPool forkJoinPool;
    private volatile boolean cancelScan = false;

    public FolderScanner() {
        this.folderScanExecutor = Executors.newFixedThreadPool(PROCESSOR_COUNT);
        this.forkJoinPool = new ForkJoinPool(PROCESSOR_COUNT);
    }

    public void shutdown() {
        cancelScan = true;
        folderScanExecutor.shutdownNow();
        forkJoinPool.shutdownNow();
    }

    public void cancelScan() {
        cancelScan = true;
    }

    public void resetCancelFlag() {
        cancelScan = false;
    }

    public boolean isCancelled() {
        return cancelScan;
    }

    public CompletableFuture<List<FolderInfo>> scanFolderAsync(
            Path folder,
            Consumer<String> progressCallback,
            Consumer<FolderInfo> directoryUpdateCallback,
            AtomicInteger taskCounter) {

        return CompletableFuture.supplyAsync(() -> {
                    try (Stream<Path> stream = Files.list(folder)) {
                        return stream.collect(Collectors.toList());
                    } catch (IOException e) {
                        throw new CompletionException(e);
                    }
                }, folderScanExecutor)
                .thenApply(paths -> {
                    List<FolderInfo> infos = new ArrayList<>();

                    for (Path path : paths) {
                        try {
                            if (Files.isDirectory(path)) {
                                infos.add(new FolderInfo(path, 0, 0, true));
                            } else {
                                long size = Files.size(path);
                                infos.add(new FolderInfo(path, size, 1, false));
                            }
                        } catch (IOException e) {
                            AppErrors.logError(e);
                            infos.add(new FolderInfo(path, 0, 0, Files.isDirectory(path)));
                        }
                    }

                    return infos;
                })
                .thenCompose(initialInfos -> {
                    // Get all directories that need size calculation
                    List<FolderInfo> directories = initialInfos.stream()
                            .filter(FolderInfo::isDirectory)
                            .collect(Collectors.toList());

                    if (directories.isEmpty()) {
                        return CompletableFuture.completedFuture(initialInfos);
                    }

                    // Set the initial task count
                    taskCounter.set(directories.size());

                    // Process ALL directories in parallel using the executor pool
                    List<CompletableFuture<FolderInfo>> futures = directories.stream()
                            .map(info -> CompletableFuture.supplyAsync(() -> {
                                try {
                                    DirectorySizeInfo size = calculateDirectorySize(info.path());
                                    FolderInfo updated = new FolderInfo(info.path(), size.size(), size.fileCount(), true);

                                    // Update UI with this directory's info
                                    directoryUpdateCallback.accept(updated);

                                    return updated;

                                } catch (IOException e) {
                                    AppErrors.logError(e);
                                    return info; // Return original if calculation fails
                                } finally {
                                    int remaining = taskCounter.decrementAndGet();
                                    progressCallback.accept("Calculating sizes... " + remaining + " remaining");
                                }
                            }, folderScanExecutor))
                            .collect(Collectors.toList());

                    // Wait for all directory calculations to complete
                    return CompletableFuture.allOf(futures.toArray(new CompletableFuture[0]))
                            .thenApply(v -> {
                                // Collect all the updated directory infos
                                Map<Path, FolderInfo> updatedMap = futures.stream()
                                        .map(CompletableFuture::join)
                                        .collect(Collectors.toMap(FolderInfo::path, fi -> fi));

                                // Replace directories in the original list with updated versions
                                return initialInfos.stream()
                                        .map(info -> info.isDirectory() ? updatedMap.getOrDefault(info.path(), info) : info)
                                        .collect(Collectors.toList());
                            });
                });
    }

    public List<Path> scanAllFilesAndFolders(Path root) throws IOException {
        List<Path> results = new ArrayList<>();

        Files.walkFileTree(root, new SimpleFileVisitor<>() {
            @Override
            public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                results.add(dir);
                return FileVisitResult.CONTINUE;
            }

            @Override
            public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                results.add(file);
                return FileVisitResult.CONTINUE;
            }
        });

        return results;
    }

    private DirectorySizeInfo calculateDirectorySize(Path directory) throws IOException {
        if (cancelScan) return new DirectorySizeInfo(0, 0);

        try {
            return forkJoinPool.submit(() -> {
                final AtomicLong size = new AtomicLong(0);
                final AtomicInteger fileCount = new AtomicInteger(0);

                try {
                    Files.walkFileTree(directory, new SimpleFileVisitor<>() {
                        @Override
                        public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                            if (cancelScan) return FileVisitResult.TERMINATE;
                            size.addAndGet(attrs.size());
                            fileCount.incrementAndGet();
                            return FileVisitResult.CONTINUE;
                        }

                        @Override
                        public FileVisitResult visitFileFailed(Path file, IOException exc) {
                            return FileVisitResult.CONTINUE;
                        }

                        @Override
                        public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                            if (cancelScan) return FileVisitResult.TERMINATE;
                            return FileVisitResult.CONTINUE;
                        }
                    });
                } catch (IOException e) {
                    AppErrors.handleException("Error calculating directory size", e);
                }

                return new DirectorySizeInfo(size.get(), fileCount.get());
            }).get();
        } catch (InterruptedException | ExecutionException e) {
            throw new IOException("Error calculating directory size", e);
        }
    }
}