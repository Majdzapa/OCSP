package lu.incert.ocsp.auth;

import lu.incert.ocsp.auth.config.AppAuthProperties;
import lu.incert.ocsp.auth.controller.UserManagementController;
import lu.incert.ocsp.auth.dto.CreateUserRequest;
import lu.incert.ocsp.auth.dto.UpdateUserRequest;
import lu.incert.ocsp.auth.dto.UserCertificateDto;
import lu.incert.ocsp.auth.dto.UserDto;
import lu.incert.ocsp.auth.entity.AuthSource;
import lu.incert.ocsp.auth.service.IdentityService;
import lu.incert.ocsp.auth.service.UserCertificateService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class UserManagementControllerTest {

    @Mock
    private IdentityService identityService;

    @Mock
    private UserCertificateService userCertificateService;

    private static UserManagementController controllerWithMode(String mode, IdentityService idSvc, UserCertificateService certSvc) {
        AppAuthProperties props = new AppAuthProperties();
        props.setMode(mode);
        return new UserManagementController(idSvc, certSvc, props);
    }

    @Test
    void keycloakModeRejectsLocalUserMutationsWithConflictWhileAllowingReadsAndMtlsBindings() {
        UserManagementController controller = controllerWithMode("KEYCLOAK", identityService, userCertificateService);
        var auth = new UsernamePasswordAuthenticationToken("admin", "n/a");

        ResponseEntity<?> createRes = controller.createUser(
                new CreateUserRequest("alice", "Secret123!", "alice@incert.lu", "Alice", true, "default", List.of("VIEWER")));
        assertThat(createRes.getStatusCode()).isEqualTo(HttpStatus.CONFLICT);

        ResponseEntity<?> updateRes = controller.updateUser(
                "user-1", new UpdateUserRequest("alice@incert.lu", "Alice", null, true, "default", List.of("VIEWER")), auth);
        assertThat(updateRes.getStatusCode()).isEqualTo(HttpStatus.CONFLICT);

        ResponseEntity<?> enabledRes = controller.setEnabled("user-1", new UserManagementController.SetEnabledPayload(false), auth);
        assertThat(enabledRes.getStatusCode()).isEqualTo(HttpStatus.CONFLICT);

        ResponseEntity<?> resetRes = controller.resetPassword("user-1", new UserManagementController.ResetPasswordPayload("Secret123!"));
        assertThat(resetRes.getStatusCode()).isEqualTo(HttpStatus.CONFLICT);

        ResponseEntity<?> deleteRes = controller.deleteUser("user-1", false, auth);
        assertThat(deleteRes.getStatusCode()).isEqualTo(HttpStatus.CONFLICT);

        verify(identityService, never()).createUser(any());
        verify(identityService, never()).updateUser(any(), any(), any());
        verify(identityService, never()).setEnabled(any(), anyBoolean(), any());
        verify(identityService, never()).resetPassword(any(), any());
        verify(identityService, never()).deleteUser(any(), anyBoolean(), any());

        UserDto sampleUser = new UserDto(
                "user-1", "alice", AuthSource.KEYCLOAK, "alice@incert.lu", "Alice",
                true, "default", false, null, List.of("VIEWER"), Instant.now(), Instant.now());
        when(identityService.listUsers()).thenReturn(List.of(sampleUser));
        assertThat(controller.listUsers().getBody()).containsExactly(sampleUser);

        when(userCertificateService.listUserCertificates("user-1")).thenReturn(List.<UserCertificateDto>of());
        assertThat(controller.listUserCertificates("user-1").getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void selfManagementModeAllowsCreatingUsers() {
        UserManagementController controller = controllerWithMode("SELF_MANAGEMENT", identityService, userCertificateService);
        CreateUserRequest request = new CreateUserRequest(
                "bob", "Secret123!", "bob@incert.lu", "Bob", true, "default", List.of("OPERATOR"));
        UserDto created = new UserDto(
                "user-2", "bob", AuthSource.LOCAL, "bob@incert.lu", "Bob",
                true, "default", false, null, List.of("OPERATOR"), Instant.now(), Instant.now());
        when(identityService.createUser(request)).thenReturn(created);

        ResponseEntity<?> res = controller.createUser(request);

        assertThat(res.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        assertThat(res.getBody()).isEqualTo(created);
    }
}
