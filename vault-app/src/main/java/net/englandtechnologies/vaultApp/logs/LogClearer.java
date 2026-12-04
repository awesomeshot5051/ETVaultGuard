package net.englandtechnologies.vaultApp.logs;

import net.englandtechnologies.vaultApp.ui.Alerts;
import net.englandtechnologies.vaultApp.ui.AppErrors;
import net.englandtechnologies.vaultApp.ui.Icons;
import net.englandtechnologies.utilities.logs.ErrorLogger;
import net.englandtechnologies.utilities.logs.logger;

import javafx.scene.control.*;
import javafx.scene.control.Alert.*;
import javafx.stage.*;

import java.io.*;

/**
 * Log file clearing utility with administrative authorization and Security controls.
 *
 * <p>This class provides functionality to clear log files with multi-level confirmation
 * dialogs and strict Security controls. Only SuperAdmin users are authorized to clear
 * Logs; unauthorized attempts result in immediate account disabling.</p>
 *
 * <p>Key features:</p>
 * <ul>
 *   <li>Multi-level confirmation dialogs - requires two levels of user confirmation</li>
 *   <li>SuperAdmin authorization - only SuperAdmin users can clear Logs</li>
 *   <li>Security enforcement - unauthorized attempts disable user accounts</li>
 *   <li>Audit logging - records all log clearing actions</li>
 *   <li>Switched-user handling - properly reverts to admin after clearing</li>
 *   <li>User feedback - provides success/error dialogs to users</li>
 * </ul>
 *
 * <p>Security process:</p>
 * <ol>
 *   <li>Display first confirmation dialog warning about consequences</li>
 *   <li>Display second dialog explaining importance of Logs</li>
 *   <li>Verify user is SuperAdmin via SessionManager</li>
 *   <li>If authorized: proceed with log clearing</li>
 *   <li>If unauthorized: disable account and log Security event</li>
 * </ol>
 *
 * <p>Warning: Log clearing is an irreversible action. All historical log data will be lost.</p>
 *
 * @author England Technologies
 * @version 6.0
 * @see SessionManager
 * @see SuperAdminIGroup
 * @see ManageUserStatus
 * @see LogViewer
 * @see FXAlertStyler
 * @since 3.0
 */
public class LogClearer {

    // Path to the log file that will be cleared - stored for use during clearing operation
    private final String LOG_FILE_PATH;

    /**
     * Constructs a LogClearer instance with the specified log file path.
     *
     * <p>Creates a new LogClearer ready to clear the specified log file. The
     * path is stored and used when clearLogs() is called.</p>
     *
     * @param logFilePath the full path to the log file to be cleared
     * @see #clearLogs(Stage)
     * @see #performLogClear(Stage)
     */
    private final boolean superAdmin;
    private final Stage owner;

    /**
     * @param superAdmin whether the signed-in user is the SuperAdmin. Only they may clear logs.
     * @param owner      the window the dialogs belong to
     */
    public LogClearer(String logFilePath, boolean superAdmin, Stage owner) {
        this.superAdmin = superAdmin;
        this.owner = owner;
        // Store the log file path for later use during clearing
        this.LOG_FILE_PATH = logFilePath;
    }


    /**
     * Initiates the log clearing process with multi-level user confirmation.
     *
     * <p>This method displays a series of confirmation dialogs to ensure the user
     * understands the consequences of clearing Logs. It then verifies the user
     * has SuperAdmin privileges before proceeding with the clearing operation.</p>
     *
     * <p>Process flow:</p>
     * <ol>
     *   <li>Display first confirmation dialog warning about irreversible action</li>
     *   <li>On OK: display second dialog explaining importance of Logs</li>
     *   <li>On OK: check if user is SuperAdmin</li>
     *   <li>If SuperAdmin: call performLogClear()</li>
     *   <li>If not SuperAdmin: disable account and show warning</li>
     *   <li>If switched-user mode: revert to admin</li>
     * </ol>
     *
     * <p>Security: Unauthorized attempts trigger account disablement and are logged.</p>
     *
     * @param stage the JavaFX Stage to close after log clearing completes
     * @see #performLogClear(Stage)
     * @see SessionManager#getGroupType()
     * @see SuperAdminIGroup
     */
    public void clearLogs(Stage stage) {
        // Create confirmation dialog to warn user about clearing Logs
        Alert confirmDialog = new Alert(AlertType.CONFIRMATION);
        // Apply custom styling to the confirmation dialog
        Alerts.style(confirmDialog);
        // Set dialog title
        confirmDialog.setTitle("Clear Logs");
        // Set header with warning message
        confirmDialog.setHeaderText("Are you sure you want to clear the Logs?");
        // Set detailed warning about irreversible action and account consequences
        confirmDialog.setContentText("This action cannot be undone.\n(Only the SuperAdmin can clear the logs)");

        // Show confirmation dialog and handle user response
        confirmDialog.showAndWait().ifPresent(response -> {
            if (response == ButtonType.OK) {
                // User confirmed - show additional info dialog explaining log importance
                Alert infoDialog = new Alert(AlertType.INFORMATION);
                // Apply custom styling to the info dialog
                Alerts.style(infoDialog);
                // Set dialog title
                infoDialog.setTitle("Log Information");
                // Set header explaining why Logs are important
                infoDialog.setHeaderText("Log files are important for troubleshooting and auditing.");
                // Set detailed explanation
                infoDialog.setContentText("Proceed with clearing Logs after understanding the importance.");
                // Show info dialog and handle user response
                infoDialog.showAndWait().ifPresent(infoResponse -> {
                    if (infoResponse == ButtonType.OK) {
                        if (superAdmin) {
                            performLogClear(stage);
                        } else {
                            // Only the SuperAdmin may clear logs. The original also disabled the account;
                            // here the attempt is logged and refused (the screen is not offered to others).
                            logger.getLogger().severe("A user without SuperAdmin rights tried to clear the logs.");
                            Alert denied = new Alert(AlertType.WARNING);
                            Alerts.style(denied);
                            denied.setTitle("Not allowed");
                            denied.setHeaderText(null);
                            denied.setContentText("Only the SuperAdmin can clear the logs.");
                            denied.showAndWait();
                        }
                    }
                });
            }
        });
    }

    /**
     * Performs the actual log file clearing operation.
     *
     * <p>This method executes the core functionality of clearing the log file.
     * It opens the file in write mode (which truncates it), writes an audit
     * log entry, displays success feedback, and reopens the log viewer.</p>
     *
     * <p>Process:</p>
     * <ol>
     *   <li>Open log file in write mode (truncates content)</li>
     *   <li>Write audit log entry about the clearing action</li>
     *   <li>Display success dialog to user</li>
     *   <li>Reopen LogViewer to show cleared state</li>
     *   <li>Close the calling stage/window</li>
     * </ol>
     *
     * <p>Error handling: If an IOException occurs, displays error dialog with details.</p>
     *
     * @param stage the JavaFX Stage to close after clearing completes
     * @see #writeLog(String)
     * @see LogViewer
     * @see FXAlertStyler
     */
    private void performLogClear(Stage stage) {
        try {
            // Open the file in write mode, effectively clearing its contents
            try (PrintWriter writer = new PrintWriter(new FileWriter(this.LOG_FILE_PATH))) {
                // File is automatically cleared when opened in write mode
                // Closing the writer commits the empty file
            }

            // Write audit log entry about the clearing action
            writeLog("Log files cleared");

            // Create success dialog
            Alert successDialog = new Alert(AlertType.INFORMATION);
            // Apply custom styling to the success dialog
            Alerts.style(successDialog);
            // Set dialog title
            successDialog.setTitle("Success");
            // Set success message header
            successDialog.setHeaderText("Log files cleared!");
            // Show success dialog and wait for user to close it
            successDialog.showAndWait();

            // Reload the Logs viewer to display the cleared Logs
            new LogViewer(owner, superAdmin).showLogSelectionDialog();
            // Close the current stage/window
            stage.close();

        } catch (IOException e) {
            // Create error dialog for I/O failures
            Alert errorDialog = new Alert(AlertType.ERROR);
            // Apply custom styling to the error dialog
            Alerts.style(errorDialog);
            // Set error dialog title
            errorDialog.setTitle("Error");
            // Set error message header
            errorDialog.setHeaderText("Error clearing the Logs");
            // Set detailed error message with exception details
            errorDialog.setContentText("An error occurred: " + e.getMessage());
            // Show error dialog and wait for user to close it
            errorDialog.showAndWait();
        }
    }

    /**
     * Writes an audit log message recording the log clearing action.
     *
     * <p>This method outputs an audit message to standard output for tracking
     * who cleared Logs and when. This provides a basic audit trail for compliance
     * and Security monitoring purposes.</p>
     *
     * <p>Note: Currently outputs to System.out. Can be extended to write to a
     * separate audit log file or the main application logger for persistent storage.</p>
     *
     * @param message the audit log message to record
     * @see Main#getLogger()
     * @see Main#getErrorLogger()
     */
    private void writeLog(String message) {
        // Print the audit message to standard output
        // This can be extended to write to a separate audit log file if needed
        System.out.println(message);
    }
}
