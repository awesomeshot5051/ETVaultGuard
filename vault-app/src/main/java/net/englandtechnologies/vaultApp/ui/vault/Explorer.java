package net.englandtechnologies.vaultApp.ui.vault;

import javafx.animation.PauseTransition;
import javafx.application.Platform;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Node;
import javafx.scene.control.Button;
import javafx.scene.control.ContextMenu;
import javafx.scene.control.Hyperlink;
import javafx.scene.control.Label;
import javafx.scene.control.MenuItem;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.SelectionMode;
import javafx.scene.control.SeparatorMenuItem;
import javafx.scene.control.SplitPane;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableRow;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.control.TreeCell;
import javafx.scene.control.TreeItem;
import javafx.scene.control.TreeView;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.DataFormat;
import javafx.scene.input.DragEvent;
import javafx.scene.input.Dragboard;
import javafx.scene.input.KeyCode;
import javafx.scene.input.KeyEvent;
import javafx.scene.input.MouseButton;
import javafx.scene.input.TransferMode;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.DirectoryChooser;
import javafx.stage.Stage;
import javafx.util.Duration;
import net.englandtechnologies.crypto.vault.VaultEntry;
import net.englandtechnologies.utilities.Detectors.FileTypeDetector;
import net.englandtechnologies.utilities.FileUtilities.FileType;
import net.englandtechnologies.vaultApp.files.CustomMultiFileChooser;
import net.englandtechnologies.vaultApp.files.SELECTION_TYPE;
import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.vault.EditSessions;
import net.englandtechnologies.vaultApp.vault.FileTemplates;
import net.englandtechnologies.vaultApp.vault.PathSelection;
import net.englandtechnologies.vaultApp.vault.SecureDelete;
import net.englandtechnologies.vaultApp.vault.VaultStore;

import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;
import java.util.stream.Collectors;

/**
 * The vault as a file explorer: a folder tree on the left, the folder's contents on the right, a path bar, a search
 * box, and the buttons for what you do with files.
 *
 * <ul>
 * <li><b>Encrypt</b> opens the browse window. Tick any mix of files and folders; a folder is added as a real folder with
 * its contents inside, each file encrypted. A progress bar counts the files as they are done.</li>
 * <li><b>Decrypt</b> takes whatever is selected (files, folders, or both) and decrypts it to a folder you choose, with
 * the folder structure restored.</li>
 * <li>Rename, new folder, new file, cut, copy, paste, drag between folders, search, and a trash with restore.</li>
 * <li>Double-click opens a text file in the built-in editor and a picture in the viewer. Anything else, or
 * Open in System App, opens in your own program, and what you save there comes back into the vault by itself.</li>
 * </ul>
 *
 * <p>Everything that touches files runs on a background thread. The list is drawn from the store's in-memory tree, so
 * browsing never decrypts anything.</p>
 */
public final class Explorer {

    private static final DataFormat INTERNAL = new DataFormat("application/x-etvaultguard-entries");
    private static final UUID TRASH_ID = new UUID(0L, 1L);
    private static final long IMAGE_LIMIT = ImageViewerWindow.MAX_BYTES;

    private enum Mode {FOLDER, TRASH, SEARCH}

    /** What a background job produces. */
    private record Outcome(String message, List<String> problems, Runnable after) {
    }

    private interface Job {
        Outcome run(VaultStore.Listener listener, BooleanSupplier cancelled) throws Exception;
    }

    private final Stage stage;
    private final VaultStore store;
    private final EditSessions sessions;
    private final ExecutorService worker;
    private final Runnable onActive;
    private final Path scratchRoot;
    private final Path vaultFolder;

    private final BorderPane root = new BorderPane();
    private final TableView<VaultEntry> table = new TableView<>();
    private final TreeView<UUID> tree = new TreeView<>();
    private final HBox breadcrumb = new HBox(2);
    private final TextField search = new TextField();
    private final Label status = new Label();
    private final Label progressText = new Label();
    private final ProgressBar bar = new ProgressBar(0);
    private final Button cancel = new Button("Cancel");
    private final Button editing = new Button();
    private final Button encrypt = new Button("Encrypt...");
    private final Button decrypt = new Button("Decrypt...");
    private final Button newFolder = new Button("New Folder");
    private final Button newFile = new Button("New File...");
    private final Button rename = new Button("Rename");
    private final Button delete = new Button("Delete");
    private final Button cut = new Button("Cut");
    private final Button copy = new Button("Copy");
    private final Button paste = new Button("Paste");
    private final Button restore = new Button("Restore");
    private final Button emptyTrash = new Button("Empty Trash");
    private final FlowPane selectionTools = new FlowPane();
    private final Button back = new Button("Back");
    private final Button up = new Button("Up");
    private final PauseTransition searchDelay = new PauseTransition(Duration.millis(250));
    private final AtomicBoolean cancelRequested = new AtomicBoolean();
    private final java.util.ArrayDeque<UUID> history = new java.util.ArrayDeque<>();

    private Mode mode = Mode.FOLDER;
    private UUID folder = VaultEntry.ROOT;
    private String query = "";
    private List<UUID> clipboard = List.of();
    private boolean clipboardIsCut;
    private List<UUID> dragged = List.of();
    /** The last folder the person picked, or null. It is never defaulted to the home folder: some folders in it cannot be read by apps. */
    private Path lastBrowseFolder;
    private volatile boolean busy;
    private boolean updatingTree;
    private EditingPanel panel;

    /**
     * @param scratchRoot where decrypted copies are held while files are edited elsewhere and while files are decrypted
     * @param vaultFolder this account's vault folder, which must never be offered for deletion as an "original"
     * @param onActive    called on any use, so the idle timers know the person is here
     */
    public Explorer(Stage stage, VaultStore store, EditSessions sessions, ExecutorService worker, Runnable onActive,
                    Path scratchRoot, Path vaultFolder) {
        this.stage = stage;
        this.store = store;
        this.sessions = sessions;
        this.worker = worker;
        this.onActive = onActive;
        this.scratchRoot = scratchRoot;
        this.vaultFolder = vaultFolder;
        build();
        refresh();
    }

    public Node view() {
        return root;
    }

    /** @return true while a background job (an encrypt, a decrypt, a copy) is running */
    public boolean isBusy() {
        return busy;
    }

    // ------------------------------------------------------------------ layout

    private void build() {
        buildTable();
        buildTree();

        for (Button b : List.of(encrypt, decrypt, newFolder, newFile, rename, delete, cut, copy, paste, restore, emptyTrash, back, up,
                editing, cancel)) {
            b.getStyleClass().addAll("button", "vault-tool");
        }
        encrypt.setOnAction(e -> encryptFromBrowse());
        decrypt.setOnAction(e -> decryptSelected());
        newFolder.setOnAction(e -> createFolder());
        newFile.setOnAction(e -> createFile());
        rename.setOnAction(e -> renameSelected());
        delete.setOnAction(e -> deleteSelected());
        cut.setOnAction(e -> setClipboard(true));
        copy.setOnAction(e -> setClipboard(false));
        paste.setOnAction(e -> pasteHere());
        restore.setOnAction(e -> restoreSelected());
        emptyTrash.setOnAction(e -> emptyTheTrash());
        back.setOnAction(e -> goBack());
        up.setOnAction(e -> goUp());
        editing.setOnAction(e -> showEditingPanel());
        cancel.setOnAction(e -> cancelRequested.set(true));

        search.setPromptText("Search by name");
        search.setPrefWidth(200);
        searchDelay.setOnFinished(e -> applySearch());
        search.textProperty().addListener((o, was, now) -> searchDelay.playFromStart());

        // Two rows that wrap instead of forcing the window wide. The first holds what is always useful. The second
        // holds what only makes sense for the current selection or clipboard, and is hidden when none of it applies.
        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        FlowPane main = new FlowPane(6, 6, back, up, encrypt, decrypt, newFolder, newFile);
        main.setAlignment(Pos.CENTER_LEFT);
        main.setPrefWrapLength(560);
        HBox.setHgrow(main, Priority.ALWAYS);
        HBox firstRow = new HBox(8, main, search);
        firstRow.setAlignment(Pos.TOP_LEFT);
        firstRow.setPadding(new Insets(8, 10, 2, 10));
        search.setPrefWidth(170);
        selectionTools.getChildren().addAll(rename, delete, restore, emptyTrash, cut, copy, paste, editing);
        selectionTools.setHgap(6);
        selectionTools.setVgap(6);
        selectionTools.setAlignment(Pos.CENTER_LEFT);
        selectionTools.setPadding(new Insets(2, 10, 4, 10));

        breadcrumb.setAlignment(Pos.CENTER_LEFT);
        breadcrumb.setPadding(new Insets(0, 10, 6, 10));
        VBox top = new VBox(firstRow, selectionTools, breadcrumb);

        tree.setPrefWidth(200);
        tree.setMinWidth(120);
        SplitPane split = new SplitPane(tree, table);
        split.setDividerPositions(0.22);

        bar.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(bar, Priority.ALWAYS);
        cancel.setVisible(false);
        cancel.setManaged(false);
        bar.setVisible(false);
        bar.setManaged(false);
        HBox progressRow = new HBox(8, bar, cancel);
        progressRow.setAlignment(Pos.CENTER_LEFT);
        VBox bottom = new VBox(4, progressRow, progressText, status);
        bottom.setPadding(new Insets(6, 10, 8, 10));

        root.setTop(top);
        root.setCenter(split);
        root.setBottom(bottom);
        root.addEventFilter(javafx.scene.input.InputEvent.ANY, e -> onActive.run());
    }

    private void buildTable() {
        TableColumn<VaultEntry, String> name = new TableColumn<>("Name");
        name.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().name()));
        name.setPrefWidth(360);
        name.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String text, boolean empty) {
                super.updateItem(text, empty);
                VaultEntry e = empty || getTableRow() == null ? null : getTableRow().getItem();
                if (e == null) {
                    setText(null);
                    setGraphic(null);
                    return;
                }
                setText(e.name());
                setGraphic(new Label(iconFor(e)));
            }
        });
        TableColumn<VaultEntry, String> type = new TableColumn<>("Type");
        type.setCellValueFactory(c -> new SimpleStringProperty(kindOf(c.getValue())));
        type.setPrefWidth(110);
        TableColumn<VaultEntry, String> size = new TableColumn<>("Size");
        size.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().isFolder() ? "" : Format.size(c.getValue().size())));
        size.setPrefWidth(90);
        TableColumn<VaultEntry, String> modified = new TableColumn<>("Modified");
        modified.setCellValueFactory(c -> new SimpleStringProperty(Format.time(
                c.getValue().isTrashed() ? c.getValue().trashedAtMillis() : c.getValue().modifiedMillis())));
        modified.setPrefWidth(140);
        table.getColumns().addAll(List.of(name, type, size, modified));
        table.getSelectionModel().setSelectionMode(SelectionMode.MULTIPLE);
        table.getSelectionModel().getSelectedItems().addListener((javafx.collections.ListChangeListener<VaultEntry>) c -> updateButtons());

        table.setRowFactory(tv -> {
            TableRow<VaultEntry> row = new TableRow<>();
            row.setOnMouseClicked(e -> {
                if (e.getButton() == MouseButton.PRIMARY && e.getClickCount() == 2 && !row.isEmpty()) {
                    open(row.getItem());
                }
            });
            row.setOnDragDetected(e -> {
                if (row.isEmpty() || mode == Mode.TRASH || busy) {
                    return;
                }
                if (!row.isSelected()) {
                    table.getSelectionModel().clearAndSelect(row.getIndex());
                }
                dragged = selectedIds();
                Dragboard db = row.startDragAndDrop(TransferMode.MOVE);
                ClipboardContent content = new ClipboardContent();
                content.put(INTERNAL, dragged.stream().map(UUID::toString).collect(Collectors.joining(",")));
                db.setContent(content);
                e.consume();
            });
            row.setOnDragOver(e -> {
                VaultEntry target = row.getItem();
                if (target != null && target.isFolder() && acceptsDrop(e, target.id())) {
                    e.acceptTransferModes(e.getDragboard().hasFiles() ? TransferMode.COPY : TransferMode.MOVE);
                    e.consume();
                }
            });
            row.setOnDragDropped(e -> {
                VaultEntry target = row.getItem();
                if (target != null && target.isFolder() && acceptsDrop(e, target.id())) {
                    e.setDropCompleted(dropOn(e, target.id()));
                    e.consume();
                }
            });
            return row;
        });
        table.setOnDragOver(e -> {
            if (acceptsDrop(e, currentTarget())) {
                e.acceptTransferModes(e.getDragboard().hasFiles() ? TransferMode.COPY : TransferMode.MOVE);
            }
            e.consume();
        });
        table.setOnDragDropped(e -> {
            e.setDropCompleted(acceptsDrop(e, currentTarget()) && dropOn(e, currentTarget()));
            e.consume();
        });
        table.setOnKeyPressed(this::onKey);
        table.setOnContextMenuRequested(e -> {
            ContextMenu menu = contextMenu();
            if (menu != null) {
                menu.show(table, e.getScreenX(), e.getScreenY());
            }
            e.consume();
        });
    }

    private void buildTree() {
        tree.setShowRoot(true);
        tree.setCellFactory(tv -> new TreeCell<>() {
            @Override
            protected void updateItem(UUID id, boolean empty) {
                super.updateItem(id, empty);
                if (empty || id == null) {
                    setText(null);
                    setGraphic(null);
                    return;
                }
                if (id.equals(VaultEntry.ROOT)) {
                    setText("Vault");
                    setGraphic(new Label("🗄"));
                } else if (id.equals(TRASH_ID)) {
                    setText("Trash");
                    setGraphic(new Label("🗑"));
                } else {
                    setText(store.get(id).map(VaultEntry::name).orElse("?"));
                    setGraphic(new Label("📁"));
                }
            }
        });
        tree.getSelectionModel().selectedItemProperty().addListener((o, was, now) -> {
            if (updatingTree || now == null || now.getValue() == null) {
                return;
            }
            UUID id = now.getValue();
            if (id.equals(TRASH_ID)) {
                showTrash();
            } else {
                navigate(id);
            }
        });
        tree.setOnDragOver(e -> {
            UUID target = treeTarget(e);
            if (target != null && acceptsDrop(e, target)) {
                e.acceptTransferModes(e.getDragboard().hasFiles() ? TransferMode.COPY : TransferMode.MOVE);
                e.consume();
            }
        });
        tree.setOnDragDropped(e -> {
            UUID target = treeTarget(e);
            if (target != null && acceptsDrop(e, target)) {
                e.setDropCompleted(dropOn(e, target));
                e.consume();
            }
        });
    }

    /** The folder under the pointer in the tree, found from the item the event is over. */
    private UUID treeTarget(DragEvent e) {
        Node node = e.getPickResult().getIntersectedNode();
        while (node != null && !(node instanceof TreeCell)) {
            node = node.getParent();
        }
        if (node instanceof TreeCell<?> cell && cell.getItem() instanceof UUID id && !id.equals(TRASH_ID)) {
            return id;
        }
        return null;
    }

    // ------------------------------------------------------------------ what is shown

    /** Redraws the tree, the list, the path bar and the buttons from the store. */
    public void refresh() {
        // A folder that was deleted or went to the trash while we looked elsewhere cannot stay the current one.
        if (mode == Mode.FOLDER && !folder.equals(VaultEntry.ROOT) && store.get(folder).map(e -> e.isTrashed()).orElse(true)) {
            folder = VaultEntry.ROOT;
        }
        rebuildTree();
        List<VaultEntry> rows;
        Set<UUID> missing = store.missing();
        switch (mode) {
            case TRASH -> {
                rows = store.trash();
                table.setPlaceholder(new Label("The trash is empty."));
            }
            case SEARCH -> {
                rows = store.search(query, VaultEntry.ROOT);
                table.setPlaceholder(new Label("Nothing found for \"" + query + "\"."));
            }
            default -> {
                rows = store.children(folder);
                table.setPlaceholder(new Label("This folder is empty. Use Encrypt, or drag files here."));
            }
        }
        List<UUID> keep = selectedIds();
        table.setItems(FXCollections.observableArrayList(rows));
        for (int i = 0; i < rows.size(); i++) {
            if (keep.contains(rows.get(i).id())) {
                table.getSelectionModel().select(i);
            }
        }
        this.missingNow = missing;
        table.refresh();
        buildBreadcrumb();
        status.setText(rows.size() + (rows.size() == 1 ? " item" : " items")
                + (missing.isEmpty() ? "" : "   (" + missing.size() + " stored file(s) missing)")
                + (store.usedBackupIndex() ? "   The folder index was repaired from its backup." : ""));
        int open = sessions.sessions().size();
        editing.setText("Open elsewhere (" + open + ")");
        updateButtons();
        if (panel != null && panel.isShowing()) {
            panel.refresh();
        }
    }

    private Set<UUID> missingNow = Set.of();

    private void rebuildTree() {
        Set<UUID> expanded = new HashSet<>();
        collectExpanded(tree.getRoot(), expanded);
        TreeItem<UUID> rootItem = new TreeItem<>(VaultEntry.ROOT);
        rootItem.setExpanded(true);
        addFolders(rootItem, VaultEntry.ROOT, expanded, 0);
        rootItem.getChildren().add(new TreeItem<>(TRASH_ID));
        updatingTree = true;
        try {
            tree.setRoot(rootItem);
            TreeItem<UUID> wanted = mode == Mode.TRASH ? find(rootItem, TRASH_ID) : find(rootItem, folder);
            if (wanted != null && mode != Mode.SEARCH) {
                tree.getSelectionModel().select(wanted);
            } else {
                tree.getSelectionModel().clearSelection();
            }
        } finally {
            updatingTree = false;
        }
    }

    private void collectExpanded(TreeItem<UUID> item, Set<UUID> into) {
        if (item == null) {
            return;
        }
        if (item.isExpanded() && item.getValue() != null) {
            into.add(item.getValue());
        }
        for (TreeItem<UUID> child : item.getChildren()) {
            collectExpanded(child, into);
        }
    }

    private void addFolders(TreeItem<UUID> parentItem, UUID parent, Set<UUID> expanded, int depth) {
        if (depth > VaultStore.MAX_DEPTH) {
            return;
        }
        for (VaultEntry child : store.children(parent)) {
            if (child.isFolder()) {
                TreeItem<UUID> item = new TreeItem<>(child.id());
                item.setExpanded(expanded.contains(child.id()));
                addFolders(item, child.id(), expanded, depth + 1);
                parentItem.getChildren().add(item);
            }
        }
    }

    private TreeItem<UUID> find(TreeItem<UUID> from, UUID id) {
        if (from.getValue() != null && from.getValue().equals(id)) {
            return from;
        }
        for (TreeItem<UUID> child : from.getChildren()) {
            TreeItem<UUID> found = find(child, id);
            if (found != null) {
                return found;
            }
        }
        return null;
    }

    private void buildBreadcrumb() {
        breadcrumb.getChildren().clear();
        switch (mode) {
            case TRASH -> breadcrumb.getChildren().addAll(link("Vault", () -> navigate(VaultEntry.ROOT)), new Label(" > Trash"));
            case SEARCH -> breadcrumb.getChildren().addAll(link("Vault", () -> navigate(VaultEntry.ROOT)),
                    new Label(" > Search results for \"" + query + "\"   "), link("Clear", () -> search.clear()));
            default -> {
                breadcrumb.getChildren().add(link("Vault", () -> navigate(VaultEntry.ROOT)));
                for (VaultEntry part : store.path(folder)) {
                    breadcrumb.getChildren().add(new Label(" > "));
                    breadcrumb.getChildren().add(link(part.name(), () -> navigate(part.id())));
                }
            }
        }
    }

    private static Hyperlink link(String text, Runnable action) {
        Hyperlink link = new Hyperlink(text);
        link.setPadding(Insets.EMPTY);
        link.setOnAction(e -> action.run());
        return link;
    }

    private String iconFor(VaultEntry e) {
        if (e.isFolder()) {
            return "📁";
        }
        if (missingNow.contains(e.id())) {
            return "⚠";
        }
        return switch (FileTypeDetector.detect(e.name())) {
            case IMAGE -> "🖼";
            case TEXT -> "📝";
            default -> "📄";
        };
    }

    private static String kindOf(VaultEntry e) {
        if (e.isFolder()) {
            return "Folder";
        }
        String name = e.name();
        int dot = name.lastIndexOf('.');
        return dot > 0 && dot < name.length() - 1 ? name.substring(dot + 1).toUpperCase(Locale.ROOT) + " file" : "File";
    }

    /**
     * Shows each button only when it can do something: Rename, Delete, Cut and Copy when something is selected, Paste
     * when something was cut or copied, Restore and Empty Trash in the trash. The row they sit in disappears when none
     * of them applies.
     */
    private void updateButtons() {
        int selectedCount = table.getSelectionModel().getSelectedItems().size();
        boolean selected = selectedCount > 0;
        boolean inTrash = mode == Mode.TRASH;
        boolean canAdd = !busy && !inTrash;
        encrypt.setDisable(!canAdd);
        decrypt.setDisable(busy || !selected);
        newFolder.setDisable(!canAdd || mode == Mode.SEARCH);
        newFile.setDisable(!canAdd || mode == Mode.SEARCH);
        back.setDisable(history.isEmpty());
        up.setDisable(mode == Mode.FOLDER && folder.equals(VaultEntry.ROOT));

        show(rename, selectedCount == 1 && !inTrash);
        show(delete, selected);
        show(cut, selected && !inTrash);
        show(copy, selected && !inTrash);
        show(paste, !clipboard.isEmpty() && mode == Mode.FOLDER);
        show(restore, inTrash && selected);
        show(emptyTrash, inTrash && !store.trash().isEmpty());
        show(editing, sessions.any());
        for (Button b : List.of(rename, delete, cut, copy, paste, restore, emptyTrash)) {
            b.setDisable(busy);
        }
        delete.setText(inTrash ? "Delete Forever" : "Delete");
        paste.setText(clipboardIsCut ? "Paste (move)" : "Paste");
        boolean any = selectionTools.getChildren().stream().anyMatch(Node::isManaged);
        selectionTools.setVisible(any);
        selectionTools.setManaged(any);
    }

    private static void show(Node node, boolean visible) {
        node.setVisible(visible);
        node.setManaged(visible);
    }

    // ------------------------------------------------------------------ navigation

    private UUID currentTarget() {
        return mode == Mode.FOLDER ? folder : (mode == Mode.SEARCH ? folder : VaultEntry.ROOT);
    }

    private void navigate(UUID id) {
        if (mode == Mode.FOLDER && folder.equals(id)) {
            return;
        }
        if (mode == Mode.FOLDER) {
            history.push(folder);
        }
        mode = Mode.FOLDER;
        folder = id;
        if (!search.getText().isEmpty()) {
            search.setText("");
        }
        query = "";
        refresh();
    }

    private void showTrash() {
        if (mode == Mode.TRASH) {
            return;
        }
        if (mode == Mode.FOLDER) {
            history.push(folder);
        }
        mode = Mode.TRASH;
        refresh();
    }

    private void goBack() {
        if (!history.isEmpty()) {
            mode = Mode.FOLDER;
            folder = history.pop();
            refresh();
        }
    }

    private void goUp() {
        if (mode != Mode.FOLDER) {
            mode = Mode.FOLDER;
            refresh();
            return;
        }
        VaultEntry current = store.get(folder).orElse(null);
        if (current != null) {
            navigate(current.parentId());
        }
    }

    private void applySearch() {
        String text = search.getText().trim();
        if (text.isEmpty()) {
            if (mode == Mode.SEARCH) {
                mode = Mode.FOLDER;
                query = "";
                refresh();
            }
            return;
        }
        if (mode == Mode.FOLDER) {
            history.push(folder);
        }
        mode = Mode.SEARCH;
        query = text;
        refresh();
    }

    // ------------------------------------------------------------------ selection and keys

    private List<UUID> selectedIds() {
        return table.getSelectionModel().getSelectedItems().stream().map(VaultEntry::id).collect(Collectors.toList());
    }

    private List<VaultEntry> selected() {
        return new ArrayList<>(table.getSelectionModel().getSelectedItems());
    }

    private void onKey(KeyEvent e) {
        boolean ctrl = e.isShortcutDown();
        if (e.getCode() == KeyCode.ENTER) {
            List<VaultEntry> s = selected();
            if (s.size() == 1) {
                open(s.getFirst());
            }
        } else if (e.getCode() == KeyCode.DELETE) {
            deleteSelected();
        } else if (e.getCode() == KeyCode.F2) {
            renameSelected();
        } else if (e.getCode() == KeyCode.BACK_SPACE) {
            goUp();
        } else if (ctrl && e.getCode() == KeyCode.C) {
            setClipboard(false);
        } else if (ctrl && e.getCode() == KeyCode.X) {
            setClipboard(true);
        } else if (ctrl && e.getCode() == KeyCode.V) {
            pasteHere();
        } else if (ctrl && e.getCode() == KeyCode.A) {
            table.getSelectionModel().selectAll();
        } else if (ctrl && e.getCode() == KeyCode.F) {
            search.requestFocus();
        } else if (e.getCode() == KeyCode.ESCAPE && !search.getText().isEmpty()) {
            search.clear();
        } else {
            return;
        }
        e.consume();
    }

    private ContextMenu contextMenu() {
        List<VaultEntry> s = selected();
        if (s.isEmpty() || busy) {
            return null;
        }
        ContextMenu menu = new ContextMenu();
        boolean one = s.size() == 1;
        VaultEntry first = s.getFirst();
        if (mode == Mode.TRASH) {
            menu.getItems().addAll(item("Restore", this::restoreSelected), item("Decrypt...", this::decryptSelected),
                    new SeparatorMenuItem(), item("Delete Forever", this::deleteSelected));
        } else {
            if (one) {
                menu.getItems().add(item("Open", () -> open(first)));
                if (!first.isFolder()) {
                    menu.getItems().add(item("Open in System App", () -> openExternal(first)));
                    if (FileTypeDetector.detect(first.name()) == FileType.TEXT) {
                        menu.getItems().add(item("Edit in Built-in Editor", () -> openEditor(first)));
                    }
                    if (HiddenDataDialog.applies(first)) {
                        menu.getItems().add(item("Hidden Data...", () -> new HiddenDataDialog(stage, store, first, worker, this::refresh).show()));
                    }
                }
                menu.getItems().add(new SeparatorMenuItem());
            }
            menu.getItems().add(item("Decrypt...", this::decryptSelected));
            menu.getItems().add(new SeparatorMenuItem());
            if (one) {
                menu.getItems().add(item("Rename", this::renameSelected));
            }
            menu.getItems().addAll(item("Cut", () -> setClipboard(true)), item("Copy", () -> setClipboard(false)));
            if (one && first.isFolder() && !clipboard.isEmpty()) {
                menu.getItems().add(item("Paste into Folder", () -> paste(first.id())));
            }
            menu.getItems().addAll(new SeparatorMenuItem(), item("Move to Trash", this::deleteSelected));
        }
        if (one) {
            menu.getItems().addAll(new SeparatorMenuItem(),
                    item("Properties", () -> VaultDialogs.properties(stage, store, first, missingNow.contains(first.id()))));
        }
        return menu;
    }

    private static MenuItem item(String text, Runnable action) {
        MenuItem item = new MenuItem(text);
        item.setOnAction(e -> action.run());
        return item;
    }

    // ------------------------------------------------------------------ opening

    private void open(VaultEntry e) {
        if (e == null) {
            return;
        }
        if (e.isFolder()) {
            if (mode != Mode.TRASH) {
                navigate(e.id());
            }
            return;
        }
        if (mode == Mode.TRASH) {
            Alerts.info(stage, "Trash", "Restore it first to open it.");
            return;
        }
        if (missingNow.contains(e.id())) {
            Alerts.warning(stage, "Missing File", "\"" + e.name() + "\" is listed, but its stored file is missing from the vault folder. "
                    + "You can delete the entry.");
            return;
        }
        FileType type = FileTypeDetector.detect(e.name());
        if (type == FileType.TEXT && e.size() <= TextEditorWindow.MAX_BYTES) {
            openEditor(e);
        } else if (type == FileType.IMAGE && e.size() <= IMAGE_LIMIT) {
            new ImageViewerWindow(stage, store, e, onActive).show();
        } else {
            openExternal(e);
        }
    }

    private void openEditor(VaultEntry e) {
        new TextEditorWindow(stage, store, e, onActive, this::refresh).show();
    }

    private void openExternal(VaultEntry e) {
        if (e.isFolder()) {
            return;
        }
        worker.submit(() -> {
            try {
                sessions.open(e.id());
                Platform.runLater(() -> {
                    refresh();
                    progressText.setText("Opened \"" + e.name() + "\" in your own program. Changes you save there come back into the vault by themselves.");
                });
            } catch (Exception ex) {
                Platform.runLater(() -> Alerts.error(stage, "Cannot Open", Errors.message(ex)));
            }
        });
    }

    private void showEditingPanel() {
        if (panel == null) {
            panel = new EditingPanel(stage, sessions, worker, onActive);
        }
        panel.show();
    }

    // ------------------------------------------------------------------ jobs and progress

    private void work(String verb, Job job) {
        if (busy) {
            return;
        }
        busy = true;
        cancelRequested.set(false);
        bar.setProgress(ProgressBar.INDETERMINATE_PROGRESS);
        bar.setVisible(true);
        bar.setManaged(true);
        cancel.setVisible(true);
        cancel.setManaged(true);
        progressText.setText(verb + "...");
        updateButtons();
        worker.submit(() -> {
            Outcome outcome;
            try {
                outcome = job.run(p -> Platform.runLater(() -> showProgress(verb, p)), cancelRequested::get);
            } catch (Throwable t) {
                String text = Errors.message(t);
                outcome = new Outcome(null, List.of(text), null);
            }
            Outcome done = outcome;
            Platform.runLater(() -> finish(done));
        });
    }

    private void showProgress(String verb, VaultStore.Progress p) {
        if (!busy) {
            return;
        }
        bar.setProgress(Format.fraction(p.filesDone(), p.filesTotal(), p.bytesDone(), p.bytesTotal()));
        String line = Format.progress(verb, p.filesDone(), p.filesTotal(), p.bytesDone(), p.bytesTotal());
        progressText.setText(p.current() == null || p.current().isEmpty() ? line : line + "   " + p.current());
    }

    private void finish(Outcome outcome) {
        busy = false;
        bar.setVisible(false);
        bar.setManaged(false);
        cancel.setVisible(false);
        cancel.setManaged(false);
        bar.setProgress(0);
        progressText.setText(outcome.message() == null ? "" : outcome.message());
        refresh();
        if (!outcome.problems().isEmpty()) {
            VaultDialogs.listProblems(stage, "Vault", outcome.message() == null ? "Something went wrong:" : outcome.message()
                    + "\nThese had problems:", outcome.problems());
        }
        if (outcome.after() != null) {
            outcome.after().run();
        }
    }

    private static String plural(long n, String one, String many) {
        return n + " " + (n == 1 ? one : many);
    }

    // ------------------------------------------------------------------ encrypt (files and folders together)

    /**
     * Encrypt starts with the system's own folder dialog, then shows the list where files and folders are ticked.
     *
     * <p>It does not start in the home folder: on Linux especially there are folders in it that only the person, not an
     * app, may read, and listing them fails. The system dialog is allowed to see everything the person can, and whatever
     * is picked in it is readable.</p>
     */
    private void encryptFromBrowse() {
        if (busy || mode == Mode.TRASH) {
            return;
        }
        DirectoryChooser first = new DirectoryChooser();
        first.setTitle("Choose the folder that holds what you want to encrypt");
        initialFolder(first);
        File start = first.showDialog(stage);
        if (start == null) {
            return;
        }
        lastBrowseFolder = start.toPath();
        List<File> picked = CustomMultiFileChooser.showAndWait(stage, start.toPath(), SELECTION_TYPE.BOTH);
        if (picked == null || picked.isEmpty()) {
            return;
        }
        List<Path> paths = picked.stream().map(File::toPath).collect(Collectors.toList());
        Path parent = paths.getFirst().toAbsolutePath().getParent();
        if (parent != null) {
            lastBrowseFolder = parent;
        }
        encryptPaths(paths, currentTarget());
    }

    /** Starts a folder dialog where the person last was, and nowhere in particular (the system's choice) the first time. */
    private void initialFolder(DirectoryChooser chooser) {
        if (lastBrowseFolder != null && java.nio.file.Files.isDirectory(lastBrowseFolder)) {
            chooser.setInitialDirectory(lastBrowseFolder.toFile());
        }
    }

    /**
     * Encrypts files and folders into a vault folder, whether they came from the browse window or from a drop.
     */
    private void encryptPaths(List<Path> chosen, UUID target) {
        List<Path> paths = PathSelection.withoutNested(chosen);
        if (paths.isEmpty()) {
            return;
        }
        work("Encrypting", (listener, cancelled) -> {
            VaultStore.AddResult r = store.addPaths(target, paths, listener, cancelled);
            String text = (r.canceled() ? "Canceled. " : "") + "Encrypted " + plural(r.filesAdded(), "file", "files")
                    + (r.foldersCreated() > 0 ? " in " + plural(r.foldersCreated(), "folder", "folders") : "")
                    + (r.skipped() > 0 ? " (" + plural(r.skipped(), "link or special file", "links or special files") + " skipped)" : "") + ".";
            Runnable after = r.filesAdded() > 0 ? () -> offerToDeleteOriginals(paths, r.filesAdded()) : null;
            return new Outcome(text, r.problems(), after);
        });
    }

    private void offerToDeleteOriginals(List<Path> paths, int count) {
        if (!VaultDialogs.deleteOriginals(stage, count)) {
            return;
        }
        worker.submit(() -> {
            SecureDelete.Result result = SecureDelete.deleteOriginals(paths, List.of(vaultFolder, scratchRoot));
            Platform.runLater(() -> {
                StringBuilder b = new StringBuilder("Deleted " + plural(result.deleted(), "original file", "original files") + ".");
                if (!result.refused().isEmpty()) {
                    b.append("\n\nNot touched (links, or the vault itself): ").append(String.join(", ", result.refused()));
                }
                if (!result.failed().isEmpty()) {
                    b.append("\n\nCould not be deleted: ").append(String.join(", ", result.failed()));
                }
                Alerts.info(stage, "Originals", b.toString());
            });
        });
    }

    // ------------------------------------------------------------------ decrypt (files and folders together)

    private void decryptSelected() {
        List<UUID> ids = selectedIds();
        if (busy) {
            return;
        }
        if (ids.isEmpty()) {
            Alerts.info(stage, "Decrypt", "Select one or more files or folders first. Hold Ctrl or Shift to select several, or press Ctrl+A for all.");
            return;
        }
        DirectoryChooser chooser = new DirectoryChooser();
        chooser.setTitle("Decrypt to which folder?");
        initialFolder(chooser);
        File target = chooser.showDialog(stage);
        if (target == null) {
            return;
        }
        lastBrowseFolder = target.toPath();
        VaultStore.ConflictMode mode = askAboutExisting(ids, target.toPath());
        if (mode == null) {
            return;
        }
        work("Decrypting", (listener, cancelled) -> {
            VaultStore.DecryptResult r = store.decrypt(ids, target.toPath(), scratchDir(), mode, listener, cancelled);
            String text = (r.canceled() ? "Canceled. " : "") + "Decrypted " + plural(r.filesDecrypted(), "file", "files")
                    + (r.foldersCreated() > 0 ? " and " + plural(r.foldersCreated(), "folder", "folders") : "") + " to " + target + ".";
            return new Outcome(text, r.problems(), null);
        });
    }

    /**
     * If files with the same names are already in the chosen folder, says so and asks what to do about it.
     *
     * @return the choice, or null if the person canceled
     */
    private VaultStore.ConflictMode askAboutExisting(List<UUID> ids, Path target) {
        List<Path> existing = store.existingTargets(ids, target);
        if (existing.isEmpty()) {
            return VaultStore.ConflictMode.KEEP_BOTH;
        }
        StringBuilder names = new StringBuilder();
        int shown = 0;
        for (Path p : existing) {
            if (shown++ == 8) {
                names.append("\n...and ").append(existing.size() - 8).append(" more");
                break;
            }
            names.append("\n").append(target.relativize(p));
        }
        javafx.scene.control.ButtonType keep = new javafx.scene.control.ButtonType("Keep Both");
        javafx.scene.control.ButtonType overwrite = new javafx.scene.control.ButtonType("Overwrite");
        javafx.scene.control.Alert alert = new javafx.scene.control.Alert(javafx.scene.control.Alert.AlertType.WARNING);
        alert.initOwner(stage);
        alert.setTitle("Files Already Exist");
        alert.setHeaderText(plural(existing.size(), "file already exists", "files already exist") + " in that folder");
        alert.setContentText(names + "\n\nKeep Both adds a number to the new file's name (for example \"report (1).pdf\") and leaves "
                + "the existing file alone. Overwrite replaces the existing file with the one from the vault, and cannot be undone.");
        alert.getButtonTypes().setAll(keep, overwrite, javafx.scene.control.ButtonType.CANCEL);
        Alerts.style(alert);
        javafx.scene.control.ButtonType choice = alert.showAndWait().orElse(javafx.scene.control.ButtonType.CANCEL);
        if (choice == keep) {
            return VaultStore.ConflictMode.KEEP_BOTH;
        }
        return choice == overwrite ? VaultStore.ConflictMode.OVERWRITE : null;
    }

    private Path scratchDir() {
        try {
            java.nio.file.Files.createDirectories(scratchRoot);
        } catch (java.io.IOException ignored) {
            // Decrypting will report it.
        }
        return scratchRoot;
    }

    // ------------------------------------------------------------------ folders, files, rename, delete

    private void createFolder() {
        VaultDialogs.askName(stage, "New Folder", "Name of the new folder", "New Folder").ifPresent(name -> quick(() -> {
            VaultEntry created = store.createFolder(currentTarget(), name);
            return created.id();
        }, id -> {
            refresh();
            selectById(id);
        }));
    }

    private void createFile() {
        VaultDialogs.newFile(stage).ifPresent(name -> quick(() -> {
            String mime = "";
            try {
                String probed = java.nio.file.Files.probeContentType(Path.of(name));
                mime = probed == null ? "" : probed;
            } catch (java.io.IOException | RuntimeException ignored) {
                // The type is a convenience.
            }
            return store.createFile(currentTarget(), name, FileTemplates.contentFor(name), mime);
        }, created -> {
            refresh();
            selectById(created.id());
            if (FileTypeDetector.detect(created.name()) == FileType.TEXT) {
                openEditor(created);
            } else {
                openExternal(created);
            }
        }));
    }

    private void renameSelected() {
        List<VaultEntry> s = selected();
        if (busy || s.size() != 1 || mode == Mode.TRASH) {
            return;
        }
        VaultEntry e = s.getFirst();
        VaultDialogs.askName(stage, "Rename", "New name for \"" + e.name() + "\"", e.name())
                .filter(name -> !name.equals(e.name()))
                .ifPresent(name -> quick(() -> store.rename(e.id(), name), renamed -> {
                    refresh();
                    selectById(renamed.id());
                }));
    }

    private void deleteSelected() {
        List<UUID> ids = selectedIds();
        if (busy || ids.isEmpty()) {
            return;
        }
        if (mode == Mode.TRASH) {
            if (!Alerts.confirm(stage, "Delete Forever", "Delete " + plural(ids.size(), "item", "items") + " forever?",
                    "Folders are deleted with everything inside them. This cannot be undone.")) {
                return;
            }
            quick(() -> store.deleteForever(ids), n -> {
                refresh();
                progressText.setText("Deleted " + plural(n, "file", "files") + " forever.");
            });
        } else {
            quick(() -> {
                store.trash(ids);
                return ids.size();
            }, n -> {
                refresh();
                progressText.setText("Moved " + plural(n, "item", "items") + " to the trash. Open Trash in the list on the left to restore them.");
            });
        }
    }

    private void restoreSelected() {
        List<UUID> ids = selectedIds();
        if (busy || ids.isEmpty()) {
            return;
        }
        quick(() -> {
            store.restore(ids);
            return ids.size();
        }, n -> {
            refresh();
            progressText.setText("Restored " + plural(n, "item", "items") + ".");
        });
    }

    private void emptyTheTrash() {
        if (busy || store.trash().isEmpty()) {
            return;
        }
        if (Alerts.confirm(stage, "Empty Trash", "Delete everything in the trash forever?", "This cannot be undone.")) {
            quick(store::emptyTrash, n -> {
                refresh();
                progressText.setText("Deleted " + plural(n, "file", "files") + " forever.");
            });
        }
    }

    /** A short job that needs no progress bar. */
    private <T> void quick(Quick<T> action, java.util.function.Consumer<T> then) {
        worker.submit(() -> {
            try {
                T result = action.run();
                Platform.runLater(() -> then.accept(result));
            } catch (Throwable t) {
                Platform.runLater(() -> {
                    Alerts.error(stage, "Vault", Errors.message(t));
                    refresh();
                });
            }
        });
    }

    private interface Quick<T> {
        T run() throws Exception;
    }

    private void selectById(UUID id) {
        for (int i = 0; i < table.getItems().size(); i++) {
            if (table.getItems().get(i).id().equals(id)) {
                table.getSelectionModel().clearAndSelect(i);
                table.scrollTo(i);
                return;
            }
        }
    }

    // ------------------------------------------------------------------ cut, copy, paste

    private void setClipboard(boolean cutMode) {
        List<UUID> ids = selectedIds();
        if (ids.isEmpty() || mode == Mode.TRASH) {
            return;
        }
        clipboard = ids;
        clipboardIsCut = cutMode;
        progressText.setText((cutMode ? "Cut " : "Copied ") + plural(ids.size(), "item", "items") + ". Open a folder and press Paste.");
        updateButtons();
    }

    private void pasteHere() {
        paste(currentTarget());
    }

    private void paste(UUID target) {
        if (busy || clipboard.isEmpty()) {
            return;
        }
        List<UUID> ids = clipboard;
        boolean move = clipboardIsCut;
        if (move) {
            quick(() -> store.move(ids, target), moved -> {
                clipboard = List.of();
                refresh();
                progressText.setText("Moved " + plural(moved.size(), "item", "items") + ".");
            });
        } else {
            work("Copying", (listener, cancelled) -> {
                VaultStore.CopyResult r = store.copy(ids, target, listener, cancelled);
                return new Outcome((r.canceled() ? "Canceled. " : "") + "Copied " + plural(r.created().size(), "item", "items") + ".",
                        r.problems(), null);
            });
        }
    }

    // ------------------------------------------------------------------ drag and drop

    private boolean acceptsDrop(DragEvent e, UUID target) {
        if (busy || mode == Mode.TRASH) {
            return false;
        }
        Dragboard db = e.getDragboard();
        if (db.hasFiles()) {
            return true;
        }
        if (db.hasContent(INTERNAL) && !dragged.isEmpty()) {
            // Not onto itself. (Moving a folder into something inside itself is refused by the store, with a message.)
            return !dragged.contains(target);
        }
        return false;
    }

    private boolean dropOn(DragEvent e, UUID target) {
        Dragboard db = e.getDragboard();
        if (db.hasFiles()) {
            encryptPaths(db.getFiles().stream().map(File::toPath).collect(Collectors.toList()), target);
            return true;
        }
        if (db.hasContent(INTERNAL)) {
            List<UUID> ids = new ArrayList<>(dragged);
            dragged = List.of();
            quick(() -> store.move(ids, target), moved -> {
                refresh();
                progressText.setText("Moved " + plural(moved.size(), "item", "items") + ".");
            });
            return true;
        }
        return false;
    }

    /** Used by the window when the store reports a change made elsewhere (an edit saved from another program). */
    public void sessionsChanged() {
        Platform.runLater(this::refresh);
    }
}
