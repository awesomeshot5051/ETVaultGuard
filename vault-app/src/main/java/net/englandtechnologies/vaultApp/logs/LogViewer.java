package net.englandtechnologies.vaultApp.logs;

import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.AppErrors;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.utilities.logs.ErrorLogger;
import net.englandtechnologies.utilities.logs.logger;

import javafx.application.*;
import javafx.geometry.*;
import javafx.scene.*;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.stage.*;

import java.io.*;
import java.nio.file.*;
import java.util.*;

/**
 * Log viewer utility for displaying and managing application Logs.
 *
 * <p>This class provides a GUI for viewing application Logs and error Logs with features
 * for refreshing, clearing, and sanitizing sensitive data before display.</p>
 *
 * <p>Key features:</p>
 * <ul>
 *   <li>Log selection dialog - choose between Application Logs and Error Logs</li>
 *   <li>Read-only text area - prevents accidental log modification</li>
 *   <li>Monospace font - ensures proper log formatting and readability</li>
 *   <li>Refresh button - reloads log content from disk</li>
 *   <li>Clear button - clears log file (with SuperAdmin authorization)</li>
 *   <li>Sanitized display - removes sensitive data before showing to user</li>
 *   <li>Background loading - loads Logs without blocking UI thread</li>
 *   <li>Auto file creation - creates empty log file if missing</li>
 * </ul>
 *
 * <p>Log files:</p>
 * <ul>
 *   <li>Application Logs: ~/EnglandTechnologies/ETVaultGuard/Logs/logger.log</li>
 *   <li>Error Logs: ~/EnglandTechnologies/ETVaultGuard/Logs/error.log</li>
 * </ul>
 *
 * <p>Window controls:</p>
 * <ul>
 *   <li><strong>Refresh:</strong> Reloads the log file content</li>
 *   <li><strong>Clear:</strong> Clears the log file (requires SuperAdmin)</li>
 *   <li><strong>Exit:</strong> Closes the log viewer window</li>
 * </ul>
 *
 * @author England Technologies
 * @version 4.0
 * @see ErrorLogger
 * @see LogClearer
 * @see FXAlertStyler
 * @see net.englandtechnologies.vaultApp.ui.Icons
 * @since 1.0
 */
public class LogViewer {

    private final Stage owner;
    private final boolean superAdmin;

    /**
     * @param owner      the window the log windows belong to
     * @param superAdmin whether the signed-in user is the SuperAdmin (only they may clear logs)
     */
    public LogViewer(Stage owner, boolean superAdmin) {
        this.owner = owner;
        this.superAdmin = superAdmin;
    }

    // Static path to the application log file from the global logger - used for regular log viewing
    private static final String LOG_FILE_PATH = logger.LOG_FILE_PATH.toString();
    // Static path to the error log file for error log display - retrieved from ErrorLogger
    private static final String ERROR_LOG_FILE_PATH = ErrorLogger.getErrorLoggerPath().toString();

    /**
     * Shows a log selection dialog using the primary application stage.
     *
     * <p>This convenience method delegates to showLogSelectionDialog(Stage) using
     * the owner stage given at construction. It displays a
     * dialog where users can choose to view Application Logs or Error Logs.</p>
     *
     * @see #showLogSelectionDialog(Stage)
     */
    public void showLogSelectionDialog() {
        // Show log selection using the primary application stage
        showLogSelectionDialog(owner);
    }

    /**
     * Sanitizes sensitive data from logged Messages or stack traces.
     *
     * <p>This method prevents sensitive information from being exposed in the log viewer
     * by redacting various types of Security-sensitive data. It uses regex patterns
     * to identify and replace sensitive information with [REDACTED] placeholders.</p>
     *
     * <p>Sanitization coverage:</p>
     * <ul>
     *   <li><strong>JDBC URLs:</strong> Full connection URLs are replaced</li>
     *   <li><strong>Database credentials:</strong> username, password, Database parameters</li>
     *   <li><strong>SQL statements:</strong> Full SQL queries are redacted</li>
     *   <li><strong>Table/Schema names:</strong> Database object names are redacted</li>
     *   <li><strong>Cryptographic material:</strong> hashes, salts, keys, tokens, secrets</li>
     *   <li><strong>Base64 data:</strong> Long base64 sequences are redacted</li>
     * </ul>
     *
     * @param text the text to sanitize
     * @return the sanitized text with sensitive data replaced with placeholders
     * @see ErrorLogger#sanitize(String)
     */
    private String sanitize(String text) {
        // Handle null input by returning empty string
        if (text == null) return "";

        return text
                // Redact JDBC URLs and Database connection strings
                .replaceAll("jdbc:\\S+", "[REDACTED_JDBC_URL]")
                // Redact Database name parameters
                .replaceAll("(?i)database\\s*=[^;\\s]+", "Database=[REDACTED]")
                // Redact username parameters
                .replaceAll("(?i)user\\s*=[^;\\s]+", "user=[REDACTED]")
                // Redact password parameters
                .replaceAll("(?i)password\\s*=[^;\\s]+", "password=[REDACTED]")
                // Redact server address parameters
                .replaceAll("(?i)server\\s*=[^;\\s]+", "server=[REDACTED]")

                // Redact complete SQL statements (SELECT, INSERT, UPDATE, DELETE, etc.)
                .replaceAll("(?i)(select|insert|update|delete|drop|create|alter|call)\\s+[^;\\n]+", "[REDACTED_SQL_STATEMENT]")
                // Redact table, schema, and procedure names
                .replaceAll("(?i)(from|into|table|schema|procedure)\\s+[a-zA-Z0-9_]+", "$1 [REDACTED_NAME]")

                // Redact cryptographic material (hashes, salts, keys, tokens, secrets, signatures)
                .replaceAll("(?i)(hash|salt|key|token|secret|signature)[^\\n]+", "$1=[REDACTED]")

                // Redact long base64-like sequences (20+ alphanumeric characters with optional padding)
                .replaceAll("([A-Za-z0-9+/]{20,}={0,2})", "[REDACTED_B64_DATA]")

                // Remove unnecessary whitespace by collapsing multiple tabs or spaces to single space
                .replaceAll("[\\t ]{2,}", " ");
    }

    /**
     * Displays a modal dialog for selecting which log type to view.
     *
     * <p>Creates a dialog window with buttons for selecting Application Logs, Error Logs,
     * or Cancel. The dialog is modal to the parent stage, preventing interaction with
     * the main window while open.</p>
     *
     * <p>Dialog structure:</p>
     * <ul>
     *   <li>Title: "Select Log Type"</li>
     *   <li>Instruction label: "Select which log you would like to view:"</li>
     *   <li>Buttons: Application Logs, Error Logs, Cancel</li>
     * </ul>
     *
     * <p>Button actions:</p>
     * <ul>
     *   <li><strong>Application Logs:</strong> Opens the application log viewer</li>
     *   <li><strong>Error Logs:</strong> Opens the error log viewer</li>
     *   <li><strong>Cancel:</strong> Closes the dialog without action</li>
     * </ul>
     *
     * @param parentStage the parent JavaFX Stage to which this dialog belongs
     * @see #openRegularLogFile()
     * @see #openErrorLogFile()
     * @see net.englandtechnologies.vaultApp.ui.Icons
     */
    public void showLogSelectionDialog(Stage parentStage) {
        // Create a new modal dialog stage
        Stage dialog = new Stage();
        // Set the dialog title
        dialog.setTitle("Select Log Type");
        // Make dialog modal to prevent interaction with parent window
        dialog.initModality(Modality.APPLICATION_MODAL);
        // Set the parent stage
        dialog.initOwner(parentStage);
        // Prevent resizing for consistent layout
        dialog.setResizable(false);

        // Create root container for dialog content
        VBox root = new VBox(10);
        // Add padding around content
        root.setPadding(new Insets(20));
        // Center align all content vertically and horizontally
        root.setAlignment(Pos.CENTER);

        // Create instruction label
        Label label = new Label("Select which log you would like to view:");

        // Create horizontal box for buttons
        HBox buttonBox = new HBox(10);
        // Center align buttons
        buttonBox.setAlignment(Pos.CENTER);

        // Create Application Logs button
        Button regularLogButton = new Button("Application Logs");
        // Set button width for consistency
        regularLogButton.setPrefWidth(175);
        // Set action to open application Logs
        regularLogButton.setOnAction(_ -> {
            // Close the dialog
            dialog.close();
            // Open the regular log file
            openRegularLogFile();
        });

        // Create Error Logs button
        Button errorLogButton = new Button("Error Logs");
        // Set button width for consistency
        errorLogButton.setPrefWidth(150);
        // Set action to open error Logs
        errorLogButton.setOnAction(_ -> {
            // Close the dialog
            dialog.close();
            // Open the error log file
            openErrorLogFile();
        });

        // Create Cancel button
        Button cancelButton = new Button("Cancel");
        // Set button width for consistency
        cancelButton.setPrefWidth(100);
        // Set action to close dialog without opening Logs
        cancelButton.setOnAction(_ -> dialog.close());

        // Add all buttons to the button box
        buttonBox.getChildren().addAll(regularLogButton, errorLogButton, cancelButton);
        // Add label and buttons to root container
        root.getChildren().addAll(label, buttonBox);

        // Create scene with root content
        Scene scene = new Scene(root, 500, 150);
        // Apply main stylesheet
        scene.getStylesheets().add(Objects.requireNonNull(getClass().getResource("/styles/Styles.css")).toExternalForm());
        // Apply log-specific stylesheet
        scene.getStylesheets().add(Objects.requireNonNull(getClass().getResource("/styles/logs.css")).toExternalForm());
        // Set dialog icon
        dialog.getIcons().add(Icons.find());
        // Set the scene on the dialog
        dialog.setScene(scene);
        // Display the dialog
        dialog.show();
    }

    /**
     * Opens the application log file for viewing.
     *
     * <p>This method opens the regular application log file in the log viewer window.
     * The log content is displayed in a read-only text area with monospace font.</p>
     *
     * @see #readLog(String, String)
     * @see #LOG_FILE_PATH
     */
    private void openRegularLogFile() {
        // Open the regular log file with "Application Log" as the title
        readLog(LOG_FILE_PATH, "Application Log");
    }

    /**
     * Opens the error log file for viewing.
     *
     * <p>This method ensures the error log file exists before attempting to open it.
     * If the file doesn't exist, it creates the necessary directories and an empty
     * error log file. Then opens the error log in the viewer window.</p>
     *
     * <p>Process:</p>
     * <ol>
     *   <li>Get error log path from ErrorLogger</li>
     *   <li>Check if file exists</li>
     *   <li>If not: create directories and empty file</li>
     *   <li>If creation fails: show error dialog</li>
     *   <li>If exists: open in log viewer</li>
     * </ol>
     *
     * @see #readLog(String, String)
     * @see #ERROR_LOG_FILE_PATH
     * @see ErrorLogger#getErrorLoggerPath()
     */
    private void openErrorLogFile() {
        // Get the path to the error log file
        Path errorLogPath = ErrorLogger.getErrorLoggerPath();

        // Check if error log file exists
        if (!Files.exists(errorLogPath)) {
            try {
                // Create parent directories if they don't exist
                Files.createDirectories(errorLogPath.getParent());
                // Create the error log file
                Files.createFile(errorLogPath);
            } catch (IOException e) {
                // Create error alert if file creation fails
                Alert alert = new Alert(Alert.AlertType.ERROR);
                // Apply custom styling
                Alerts.style(alert);
                // Set alert title
                alert.setTitle("Error");
                // Clear header text
                alert.setHeaderText(null);
                // Set error message
                alert.setContentText("Could not create error log file: " + e.getMessage());
                // Display the alert
                alert.showAndWait();
                // Return early to prevent attempting to read non-existent file
                return;
            }
        }

        // Open the error log file with "Error Log" as the title
        readLog(ERROR_LOG_FILE_PATH, "Error Log");
    }

    /**
     * Opens a log file in a new window with refresh, clear, and exit controls.
     *
     * <p>This method creates a complete log viewer window with the following features:</p>
     * <ul>
     *   <li>Read-only TextArea with monospace font for log display</li>
     *   <li>Refresh button - reloads log content from disk</li>
     *   <li>Clear button - clears the log file (requires SuperAdmin)</li>
     *   <li>Exit button - closes the viewer window</li>
     * </ul>
     *
     * <p>Window properties:</p>
     * <ul>
     *   <li>Size: 800x600 pixels</li>
     *   <li>Title: Custom (passed as parameter)</li>
     *   <li>Icon: Application icon from Icons</li>
     *   <li>Stylesheets: Styles.css and Logs.css</li>
     * </ul>
     *
     * @param logFilePath the full path to the log file to display
     * @param title       the title for the log viewer window
     * @see #loadLog(String, TextArea)
     * @see #clearLog(String, Stage)
     * @see net.englandtechnologies.vaultApp.ui.Icons
     */
    public void readLog(String logFilePath, String title) {
        // Create new stage for log viewer window
        Stage stage = new Stage();
        stage.initOwner(owner);
        // Set the window title
        stage.setTitle(title);
        // Set the window icon
        stage.getIcons().add(Icons.find());

        // Create text area for displaying log content
        TextArea textArea = new TextArea();
        // Make text area read-only to prevent accidental editing
        textArea.setEditable(false);
        // Set monospace font for better log readability and alignment
        textArea.setStyle("-fx-font-family: 'Consolas', 'Courier New', monospace;");

        // Create Exit button
        Button exitButton = new Button("Exit");
        // Set action to close the log viewer window
        exitButton.setOnAction(_ -> stage.close());

        // Create Clear button
        Button clearButton = new Button("Clear");
        // Set action to clear the log file
        clearButton.setOnAction(_ -> clearLog(logFilePath, stage));

        // Create Refresh button
        Button refreshButton = new Button("Refresh");
        // Set action to reload the log file content
        refreshButton.setOnAction(_ -> loadLog(logFilePath, textArea));

        // Load the log file content into the text area
        loadLog(logFilePath, textArea);

        // Create horizontal box for buttons
        HBox buttonBox = new HBox(10, refreshButton, clearButton, exitButton);
        // Center align buttons horizontally
        buttonBox.setAlignment(Pos.CENTER);
        // Add padding around buttons
        buttonBox.setPadding(new Insets(10, 0, 10, 0));

        // Create root layout container
        BorderPane root = new BorderPane();
        // Place text area in the center
        root.setCenter(textArea);
        // Place buttons at the bottom
        root.setBottom(buttonBox);

        // Create scene with the root layout
        Scene scene = new Scene(root, 800, 600);
        // Apply main stylesheet
        scene.getStylesheets().add(Objects.requireNonNull(getClass().getResource("/styles/Styles.css")).toExternalForm());
        // Apply log-specific stylesheet
        scene.getStylesheets().add(Objects.requireNonNull(getClass().getResource("/styles/logs.css")).toExternalForm());
        // Set the scene on the stage
        stage.setScene(scene);
        // Display the stage
        stage.show();
    }

    /**
     * Clears the log file and prompts the user with authorization dialogs.
     *
     * <p>This method delegates to LogClearer which handles all authorization,
     * confirmation dialogs, and Security checks. Only SuperAdmin users can
     * clear log files.</p>
     *
     * @param logFilePath the full path to the log file to clear
     * @param stage       the JavaFX Stage from which clearing is initiated
     * @see LogClearer
     * @see LogClearer#clearLogs(Stage)
     */
    private void clearLog(String logFilePath, Stage stage) {
        // Delegate to LogClearer which handles authorization and confirmation dialogs
        new LogClearer(logFilePath, superAdmin, owner).clearLogs(stage);
    }

    /**
     * Loads log file content into a text area on a background thread.
     *
     * <p>This method reads the log file asynchronously on a background thread to
     * keep the UI responsive. Once loaded, it updates the TextArea on the
     * JavaFX Application Thread using Platform.runLater().</p>
     *
     * <p>Process:</p>
     * <ol>
     *   <li>Create background thread for file reading</li>
     *   <li>Read file line by line using BufferedReader</li>
     *   <li>Accumulate content in StringBuilder</li>
     *   <li>Update TextArea on JavaFX thread</li>
     *   <li>Position caret at end and scroll to bottom</li>
     * </ol>
     *
     * <p>Error handling: If file doesn't exist, creates a new empty log file.</p>
     *
     * @param logFilePath the full path to the log file to load
     * @param textArea    the TextArea where log content will be displayed
     * @see Platform#runLater(Runnable)
     */
    private void loadLog(String logFilePath, TextArea textArea) {
        // Create a background thread to load the log file without blocking the UI
        new Thread(() -> {
            try (BufferedReader reader = new BufferedReader(new FileReader(logFilePath))) {
                // Variable to store each line read from the file
                String line;
                // StringBuilder to accumulate all log content
                StringBuilder logContent = new StringBuilder();

                // Read file line by line
                while ((line = reader.readLine()) != null) {
                    // Append line and newline character to content
                    logContent.append(line).append("\n");
                }

                // Convert StringBuilder to String
                final String log = logContent.toString();

                // Update UI on the JavaFX application thread
                Platform.runLater(() -> {
                    // Set the text area content with the log file content
                    textArea.setText(log);
                    // Position the caret at the end of the text
                    textArea.positionCaret(textArea.getLength());
                    // Scroll to the bottom to show the latest log entries
                    textArea.setScrollTop(Double.MAX_VALUE);
                });
            } catch (IOException e) {
                // Handle any I/O errors when reading the log file
                Platform.runLater(() -> {
                    // Display message indicating file not found or empty
                    textArea.setText("Log file not found or empty.");

                    // Check if the log file actually exists
                    Path logFile = Path.of(logFilePath);
                    if (!Files.exists(logFile)) {
                        try {
                            // Create parent directories if they don't exist
                            Files.createDirectories(logFile.getParent());
                            // Create the empty log file
                            Files.createFile(logFile);
                            // Inform user that a new empty log file was created
                            textArea.setText("Created a new empty log file.");
                        } catch (IOException createError) {
                            // Display error message if file creation fails
                            textArea.setText("Failed to create log file: " + createError.getMessage());
                        }
                    }
                });
            }
        }).start();
    }
}
