package net.englandtechnologies.vaultApp.ui.dashboard;

import org.junit.jupiter.api.Test;

import java.util.List;

import static net.englandtechnologies.vaultApp.ui.dashboard.DashboardFeature.*;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Which buttons each role's dashboard offers. These are the rules from the project's description:
 * switch user, system configuration and manage database belong to the SuperAdmin alone.
 */
class DashboardRolesTest {

    private static final List<DashboardFeature> SUPER_ONLY = List.of(SWITCH_USER, SYSTEM_CONFIGURATION, MANAGE_DATABASE);

    @Test
    void theSuperAdminOnlyFeaturesAreOnlyOnTheSuperAdminDashboard() {
        for (DashboardFeature feature : SUPER_ONLY) {
            assertTrue(SuperAdminDashboard.FEATURES.contains(feature), feature + " missing for the SuperAdmin");
            assertFalse(AdminDashboard.FEATURES.contains(feature), feature + " must not be on the admin dashboard");
            assertFalse(StandardDashboard.FEATURES.contains(feature), feature + " must not be on the standard dashboard");
        }
    }

    @Test
    void userManagementIsForAdminsAndAbove() {
        for (DashboardFeature feature : List.of(MANAGE_USERS, CREATE_USER, VIEW_LOGS)) {
            assertFalse(StandardDashboard.FEATURES.contains(feature), feature + " must not be on the standard dashboard");
            assertTrue(AdminDashboard.FEATURES.contains(feature));
            assertTrue(SuperAdminDashboard.FEATURES.contains(feature));
        }
    }

    @Test
    void everyoneCanChangeTheirOwnCredentials() {
        for (List<DashboardFeature> features : List.of(StandardDashboard.FEATURES, AdminDashboard.FEATURES, SuperAdminDashboard.FEATURES)) {
            assertTrue(features.contains(CHANGE_USERNAME));
            assertTrue(features.contains(CHANGE_PASSWORD));
        }
    }

    @Test
    void everyoneCanOpenTheSecuritySettings() {
        for (List<DashboardFeature> features : List.of(StandardDashboard.FEATURES, AdminDashboard.FEATURES, SuperAdminDashboard.FEATURES)) {
            assertTrue(features.contains(SECURITY));
        }
    }

    @Test
    void noRoleListsAFeatureTwice() {
        for (List<DashboardFeature> features : List.of(StandardDashboard.FEATURES, AdminDashboard.FEATURES, SuperAdminDashboard.FEATURES)) {
            assertEquals(features.size(), features.stream().distinct().count());
        }
    }

    @Test
    void featuresThatNeedAnActionNameAPolicyActionTheServerKnows() {
        List<String> known = List.of("account.change_username", "account.change_password", "users.manage", "users.create",
                "logs.view", "system.configure", "files.manage", "password_manager.use", "settings.use", "access.manage");
        for (DashboardFeature feature : DashboardFeature.values()) {
            if (feature.requiredAction() != null) {
                assertTrue(known.contains(feature.requiredAction()), feature + " uses an unknown action " + feature.requiredAction());
            }
        }
    }

    @Test
    void everyFeatureHasALabel() {
        for (DashboardFeature feature : DashboardFeature.values()) {
            assertFalse(feature.label().isBlank());
        }
    }
}
