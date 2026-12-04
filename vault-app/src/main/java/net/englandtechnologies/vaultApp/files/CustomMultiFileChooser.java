package net.englandtechnologies.vaultApp.files;

import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.AppErrors;
import net.englandtechnologies.vaultApp.ui.Icons;

import javafx.application.*;
import javafx.geometry.*;
import javafx.scene.*;
import javafx.scene.Node;
import javafx.scene.control.*;
import javafx.scene.image.*;
import javafx.scene.layout.*;
import javafx.stage.*;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.atomic.*;
import java.util.stream.*;

public class CustomMultiFileChooser {
    private final boolean analyze;
    private final FolderScanner scanner;

    // UI Components
    private ProgressBar progressBar;
    private Button cancelButton;
    private Button backButton;
    private Button upButton;
    private Button actionButton; // Browse or Select depending on mode
    private ToggleButton sortSizeButton;
    private Label currentPathLabel;
    private Label summaryLabel;
    private Label statusLabel;
    private VBox fileListVBox;

    // State
    private Path selectedFolder;
    private final Stack<Path> folderHistory = new Stack<>();
    private final Set<Path> selectedItems = new HashSet<>();
    private final List<FolderInfo> currentFolderInfos = new ArrayList<>();
    private final AtomicInteger pendingTasks = new AtomicInteger(0);
    private boolean sortBySize = false;


    // For returning selected items in non-analyze mode
    private List<Path> finalSelectedPaths = null;


    SELECTION_TYPE selectionType;

    public CustomMultiFileChooser(boolean analyze, SELECTION_TYPE type) {
        this.analyze = analyze;
        this.selectionType = type;
        this.scanner = new FolderScanner();
    }

    public void show(Stage primaryStage) {
        show(primaryStage, null);
    }

    public Stage show(Stage primaryStage, Path initialFolder) {
        setupUI(primaryStage);

        if (initialFolder != null && Files.exists(initialFolder)) {
            selectedFolder = initialFolder;
            loadFolderUI(selectedFolder);
        }
//        primaryStage.showAndWait();
        return primaryStage;
    }

    private void setupUI(Stage primaryStage) {
        // Make the stage modal if not in analyze mode
//        if (!analyze) {
//            primaryStage.initModality(Modality.APPLICATION_MODAL);
//        }

        progressBar = new ProgressBar(0);
        progressBar.getStyleClass().add("progress-bar");

        cancelButton = new Button("Cancel");
        cancelButton.getStyleClass().addAll("button", "button-cancel");

        Button refreshButton = new Button("Refresh");
        refreshButton.getStyleClass().add("button");

        backButton = new Button("Back");
        backButton.getStyleClass().add("button");

        upButton = new Button("Up");
        upButton.getStyleClass().add("button");

        sortSizeButton = new ToggleButton("Sort by Size");
        sortSizeButton.getStyleClass().add("toggle-button");

        // Top Navigation Bar Construction
        HBox buttonBar = new HBox(10);
        buttonBar.setPadding(new Insets(10));
        buttonBar.setAlignment(Pos.CENTER_LEFT);
        buttonBar.getStyleClass().add("hbox");

        // Add standard navigation buttons
        buttonBar.getChildren().addAll(cancelButton, refreshButton, backButton, upButton);

        // CONDITIONAL: Add "Browse..." button to top bar ONLY if in Encryption/Selection mode (!analyze).
        // This allows changing disks/drives using the native OS picker.
        if (!analyze) {
            Button topBrowseButton = new Button("Browse...");
            topBrowseButton.getStyleClass().add("button");
            topBrowseButton.setOnAction(_ -> openNewFolder(primaryStage));
            buttonBar.getChildren().add(topBrowseButton);
        }

        // Add sort button last
        buttonBar.getChildren().add(sortSizeButton);

        // Action button changes based on mode (Bottom Bar)
        if (analyze) {
            actionButton = new Button("Browse...");
            actionButton.getStyleClass().add("button");
            actionButton.setOnAction(_ -> openNewFolder(primaryStage));
        } else {
            actionButton = new Button("Select");
            actionButton.getStyleClass().add("button");
            actionButton.setOnAction(_ -> confirmSelection(primaryStage));
        }

        // Button actions
        cancelButton.setOnAction(_ -> scanner.cancelScan());
        refreshButton.setOnAction(_ -> {
            if (selectedFolder != null) loadFolderUI(selectedFolder);
        });
        backButton.setOnAction(_ -> goBackFolder());
        upButton.setOnAction(_ -> goUpFolder());
        sortSizeButton.setOnAction(_ -> {
            sortBySize = sortSizeButton.isSelected();
            updateFileList();
        });

        currentPathLabel = new Label();
        currentPathLabel.getStyleClass().add("label-bold");

        summaryLabel = new Label();
        summaryLabel.getStyleClass().add("label-bold");
        summaryLabel.setPadding(new Insets(5, 0, 5, 0));

        statusLabel = new Label();
        statusLabel.getStyleClass().add("status-label");

        fileListVBox = new VBox(10);
        fileListVBox.setPadding(new Insets(10));
        fileListVBox.getStyleClass().add("vbox");

        ScrollPane scrollPane = new ScrollPane(fileListVBox);
        scrollPane.setFitToWidth(true);
        scrollPane.setVbarPolicy(ScrollPane.ScrollBarPolicy.ALWAYS);
        scrollPane.getStyleClass().add("scroll-pane");

        // Bottom button bar (with select button on right in non-analyze mode)
        HBox bottomBar = new HBox(10);
        bottomBar.setPadding(new Insets(10));
        bottomBar.setAlignment(Pos.CENTER_RIGHT);
        bottomBar.getChildren().add(actionButton);
        bottomBar.getStyleClass().add("hbox");

        VBox mainLayout = new VBox(10, progressBar, buttonBar, currentPathLabel, summaryLabel, statusLabel, scrollPane, bottomBar);
        mainLayout.setPadding(new Insets(10));
        mainLayout.getStyleClass().add("vbox");

        Scene scene = new Scene(mainLayout, 800, 600);
        scene.getStylesheets().add(Objects.requireNonNull(getClass().getResource("/styles/Styles.css")).toExternalForm());

        primaryStage.setTitle(analyze ? "Folder Analysis" : "Select Files and Folders");
        primaryStage.setScene(scene);

        if (primaryStage.getOwner() instanceof Stage ownerStage && !ownerStage.getIcons().isEmpty()) {
            primaryStage.getIcons().add(ownerStage.getIcons().getFirst());
        } else {
            Image icon = Icons.find();
            primaryStage.getIcons().add(icon);
        }


        primaryStage.setOnCloseRequest(_ -> scanner.shutdown());
    }

    private void openNewFolder(Stage stage) {
        DirectoryChooser directoryChooser = new DirectoryChooser();
        directoryChooser.setTitle("Select Folder to Open");

        if (selectedFolder != null && Files.exists(selectedFolder)) {
            directoryChooser.setInitialDirectory(selectedFolder.toFile());
        }

        File selectedDir = directoryChooser.showDialog(stage);
        if (selectedDir != null) {
            if (selectedFolder != null) {
                folderHistory.push(selectedFolder);
            }
            selectedFolder = selectedDir.toPath();
            loadFolderUI(selectedFolder);
        }
    }

    private void confirmSelection(Stage stage) {
        if (selectedItems.isEmpty()) {
            Alert alert = new Alert(Alert.AlertType.WARNING);
            Alerts.style(alert);
            alert.setTitle("No Selection");
            alert.setHeaderText("No items selected");
            alert.setContentText("Please select at least one item.");
            alert.showAndWait();
            return;
        }

        finalSelectedPaths = new ArrayList<>(selectedItems);
        stage.close();
    }

    /**
     * Returns the list of selected paths converted to Files.
     */
    public List<File> getSelectedFiles() {
        if (finalSelectedPaths == null) return new ArrayList<>();
        return finalSelectedPaths.stream()
                .map(Path::toFile)
                .collect(Collectors.toList());
    }

    /**
     * Shows the file chooser and waits for user selection.
     * Guaranteed to return a List<File> respecting the SELECTION_TYPE.
     *
     * @param parentStage   The parent stage
     * @param initialFolder The initial folder to display
     * @param type          The type of selection (FILE, FOLDER, or BOTH)
     * @return List of selected files, or an empty list if cancelled
     */
    public static List<File> showAndWait(Stage parentStage, Path initialFolder, SELECTION_TYPE type) {
        CustomMultiFileChooser chooser = new CustomMultiFileChooser(false, type);

        Stage chooserStage = new Stage();
        chooserStage.initOwner(parentStage);
        chooserStage.initModality(Modality.WINDOW_MODAL);

        chooser.show(chooserStage, initialFolder);

        // Wait for the stage to close
        if (!chooserStage.isShowing()) {
            chooserStage.showAndWait();
        }

        return chooser.getSelectedFiles();
    }

    /**
     * Shows the file chooser and waits for user selection, starting from current directory
     *
     * @param stage The parent stage
     * @return List of selected files, or null if cancelled
     */
    public static List<?> showAndWait(Stage stage, SELECTION_TYPE type) {
        File currentDir = new File(System.getProperty("user.dir"));
        Path initialPath = currentDir.exists() ? currentDir.toPath() : Paths.get(System.getProperty("user.home"));
        return showAndWait(stage, initialPath, type);
    }

    private void loadFolderUI(Path folder) {
        if (folder == null) return;

        scanner.resetCancelFlag();
        pendingTasks.set(0);
        fileListVBox.getChildren().clear();
        selectedItems.clear();
        summaryLabel.setText("Loading...");
        progressBar.setProgress(ProgressIndicator.INDETERMINATE_PROGRESS);
        statusLabel.setText("Starting scan...");
        currentPathLabel.setText(folder.toString());

        backButton.setDisable(folderHistory.isEmpty());
        upButton.setDisable(folder.getParent() == null);

        scanner.scanFolderAsync(
                        folder,
                        progress -> Platform.runLater(() -> statusLabel.setText(progress)),
                        updatedInfo -> Platform.runLater(() -> {
                            replaceFolderInfo(updatedInfo);
                            updateFileList();
                            updateSummary(currentFolderInfos);
                        }),
                        pendingTasks
                )
                .thenAccept(finalInfos -> Platform.runLater(() -> {
                    currentFolderInfos.clear();
                    currentFolderInfos.addAll(finalInfos);

                    updateFileList();
                    updateSummary(currentFolderInfos);

                    statusLabel.setText("Scan complete");
                    progressBar.setProgress(1);
                }))
                .exceptionally(ex -> {
                    Platform.runLater(() -> {
                        statusLabel.setText("Error: " + ex.getMessage());
                        summaryLabel.setText("Scan failed");
                        progressBar.setProgress(0);
                    });
                    return null;
                });
    }

    private void updateFileList() {
        fileListVBox.getChildren().clear();

        List<FolderInfo> sortedInfos = new ArrayList<>(currentFolderInfos);

        if (sortBySize) {
            sortedInfos.sort((a, b) -> Long.compare(b.sizeBytes(), a.sizeBytes()));
        } else {
            sortedInfos.sort((a, b) -> {
                if (a.isDirectory() && !b.isDirectory()) return -1;
                if (!a.isDirectory() && b.isDirectory()) return 1;
                return a.path().getFileName().toString().compareToIgnoreCase(b.path().getFileName().toString());
            });
        }

        for (FolderInfo info : sortedInfos) {
            fileListVBox.getChildren().add(createFolderEntry(info));
        }
    }

    protected Node createFolderEntry(FolderInfo info) {
        HBox hBox = new HBox(10);
        hBox.setAlignment(Pos.CENTER_LEFT);

        // Logic to determine if this specific item allows selection
        boolean isSelectable = !analyze;

        if (isSelectable) {
            switch (selectionType) {
                case FOLDER -> isSelectable = info.isDirectory();
                case FILE -> isSelectable = !info.isDirectory();
                case BOTH -> isSelectable = true;
            }
        }

        // Only add the checkbox if it matches the requested type
        if (isSelectable) {
            CheckBox checkBox = new CheckBox();
            checkBox.getStyleClass().add("file-select-checkbox");
            checkBox.setSelected(selectedItems.contains(info.path()));
            checkBox.selectedProperty().addListener((obs, oldVal, newVal) -> {
                if (newVal) {
                    selectedItems.add(info.path());
                } else {
                    selectedItems.remove(info.path());
                }
                updateSummary(currentFolderInfos);
            });
            hBox.getChildren().add(checkBox);
        }

        Label nameLabel = new Label(info.path().getFileName().toString());
        nameLabel.getStyleClass().add("file-name-label");

        String sizeText = info.isDirectory() && info.sizeBytes() == 0 ? "Calculating..." : humanReadableByteCount(info.sizeBytes());
        String fileCountText = info.isDirectory() && info.fileCount() == 0 ? "Calculating..." : info.fileCount() + " files";

        Label sizeLabel = new Label(sizeText);
        sizeLabel.getStyleClass().add("size-label");

        Label fileCountLabel = new Label(fileCountText);
        fileCountLabel.getStyleClass().add("count-label");

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        hBox.getChildren().addAll(nameLabel, spacer, sizeLabel, fileCountLabel);

        if (info.isDirectory()) {
            Button openButton = new Button("Open");
            openButton.getStyleClass().add("button");
            openButton.setOnAction(e -> openFolder(info.path()));
            hBox.getChildren().add(openButton);

            hBox.getStyleClass().add("folder-entry");

            hBox.setOnMouseClicked(e -> {
                if (e.getClickCount() == 2 && !(e.getTarget() instanceof Button) && !(e.getTarget() instanceof CheckBox)) {
                    openFolder(info.path());
                }
            });
        } else {
            hBox.getStyleClass().add("file-entry");
        }

        // Delete button only in analyze mode
        if (analyze) {
            Button deleteButton = new Button("Delete");
            deleteButton.getStyleClass().addAll("button", "button-cancel");
            deleteButton.setOnAction(e -> {
                Alert confirmAlert = new Alert(Alert.AlertType.CONFIRMATION);
                Alerts.style(confirmAlert);
                confirmAlert.setTitle("Confirm Delete");
                confirmAlert.setHeaderText("Delete " + info.path().getFileName());
                confirmAlert.setContentText("Are you sure you want to delete this " +
                        (info.isDirectory() ? "folder" : "file") + "?");

                Optional<ButtonType> result = confirmAlert.showAndWait();
                if (result.isPresent() && result.get() == ButtonType.OK) {
                    deleteItem(info.path());
                }
            });
            hBox.getChildren().add(deleteButton);
        }

        return hBox;
    }

    protected void openFolder(Path folderPath) {
        if (selectedFolder != null) {
            folderHistory.push(selectedFolder);
        }
        selectedFolder = folderPath;
        loadFolderUI(selectedFolder);
    }

    protected void deleteItem(Path path) {
        try {
            if (Files.isDirectory(path)) {
                Files.walk(path)
                        .sorted(Comparator.reverseOrder())
                        .map(Path::toFile)
                        .forEach(File::delete);
            } else {
                Files.delete(path);
            }
            loadFolderUI(selectedFolder);
        } catch (IOException e) {
            Alert errorAlert = new Alert(Alert.AlertType.ERROR);
            Alerts.style(errorAlert);
            errorAlert.setTitle("Delete Error");
            errorAlert.setHeaderText("Could not delete " + path.getFileName());
            errorAlert.setContentText("Error: " + e.getMessage());
            errorAlert.showAndWait();
            AppErrors.logError(e);
        }
    }

    private void replaceFolderInfo(FolderInfo updated) {
        for (int i = 0; i < currentFolderInfos.size(); i++) {
            if (currentFolderInfos.get(i).path().equals(updated.path())) {
                currentFolderInfos.set(i, updated);
                return;
            }
        }
    }

    private void updateSummary(List<FolderInfo> folderInfos) {
        long totalSizeBytes = folderInfos.stream().mapToLong(FolderInfo::sizeBytes).sum();
        int totalFiles = folderInfos.stream().mapToInt(FolderInfo::fileCount).sum();

        String selectionInfo = analyze ? "" : " | Selected: " + selectedItems.size();
        summaryLabel.setText("Total Size: " + humanReadableByteCount(totalSizeBytes) +
                " | Total Files: " + totalFiles +
                " | Items: " + folderInfos.size() +
                selectionInfo);
    }

    private void goBackFolder() {
        if (!folderHistory.isEmpty()) {
            selectedFolder = folderHistory.pop();
            loadFolderUI(selectedFolder);
        }
    }

    private void goUpFolder() {
        if (selectedFolder != null && selectedFolder.getParent() != null) {
            folderHistory.push(selectedFolder);
            selectedFolder = selectedFolder.getParent();
            loadFolderUI(selectedFolder);
        }
    }

    private static String humanReadableByteCount(long bytes) {
        if (bytes < 1024) return bytes + " B";
        int exp = (int) (Math.log(bytes) / Math.log(1024));
        String pre = "KMGTPE".charAt(exp - 1) + "";
        return String.format("%.1f %sB", bytes / Math.pow(1024, exp), pre);
    }
}