package org.keycloak.it.cli.dist;

import java.util.ArrayList;
import java.util.List;

import org.keycloak.it.junit5.extension.CLIResult;
import org.keycloak.it.junit5.extension.DistributionTest;
import org.keycloak.it.junit5.extension.KeycloakRunner;
import org.keycloak.it.junit5.extension.RawDistOnly;
import org.keycloak.it.junit5.extension.StopServer.Mode;
import org.keycloak.it.junit5.extension.TestProvider;

import com.acme.provider.tenantunit.TenantUnitTestProvider;
import org.junit.jupiter.api.Test;

import static io.restassured.RestAssured.when;
import static org.hamcrest.CoreMatchers.equalTo;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * A multi-tenant persistence unit defined through {@code db-jpa-packages-<datasource>} and
 * {@code db-orm-multitenant-<datasource>}, see {@code com.acme.provider.tenantunit}.
 */
@DistributionTest(stopServer = Mode.MANUAL)
@RawDistOnly(reason = "Containers are immutable")
@TestProvider(TenantUnitTestProvider.class)
public class ConfigDefinedMultiTenancyDistTest {

    private static final String BASE = "/realms/master/tenant-unit";
    // the Hibernate ORM options cannot be set on the command line
    private static final String MULTITENANT_ENV_VAR = "KC_DB_ORM_MULTITENANT_TENANT_STORE";
    // the readiness health check includes the datasources only with metrics enabled
    private static final String[] BUILD = { "build", "--db=dev-file", "--db-kind-tenant-store=dev-mem", "--db-jpa-packages-tenant-store=com.acme.provider.tenantunit",
            "--db-kind-tenant-a=dev-mem", "--db-kind-tenant-b=dev-mem", "--health-enabled=true", "--metrics-enabled=true" };
    // the tenant datasources have no schema migration, so the table of the entity is created with the connection
    private static final String TENANT_URL = "jdbc:h2:mem:%s;DB_CLOSE_DELAY=-1;INIT=CREATE TABLE IF NOT EXISTS TENANT_UNIT_ENTITY(ID VARCHAR(255) PRIMARY KEY)";

    @Test
    void databaseMultiTenancyRoutesToTheTenantDatasources(KeycloakRunner runner) {
        runner.setEnvVar(MULTITENANT_ENV_VAR, "database");
        CLIResult result = runner.run(BUILD);
        // Quarkus logs the warning when it builds the server, for model classes that no persistence unit manages
        result.assertNoMessageGiven("Server configuration updated and persisted", "Could not find a suitable persistence unit for model classes/packages");

        // with the DATABASE strategy, the tenants are datasources of their own and no tenant has the name of the datasource
        // of the unit, so the unit must start although that datasource is disabled
        result = start(runner, "--db-enabled-tenant-store=false");
        result.assertStarted();

        when().post(BASE + "/tenant-a/a1").then().statusCode(204);
        when().post(BASE + "/tenant-a/a2").then().statusCode(204);
        when().post(BASE + "/tenant-b/b1").then().statusCode(204);
        assertEquals(List.of("a1", "a2"), listIds("tenant-a"));
        assertEquals(List.of("b1"), listIds("tenant-b"));
        // the readiness health check leaves out a disabled datasource
        assertReadiness(runner, 200, "UP");
        runner.stop();
    }

    @Test
    void readinessIncludesTheEnabledDatasourceOfTheUnit(KeycloakRunner runner) {
        runner.setEnvVar(MULTITENANT_ENV_VAR, "database");
        runner.run(BUILD).assertBuild();
        start(runner).assertStarted();

        // the tenants work, but the server is not ready
        when().post(BASE + "/tenant-a/a1").then().statusCode(204);
        assertEquals(List.of("a1"), listIds("tenant-a"));
        assertReadiness(runner, 503, "DOWN");
        runner.stop();
    }

    @Test
    void multiTenancyStrategyIsValidated(KeycloakRunner runner) {
        runner.setEnvVar(MULTITENANT_ENV_VAR, "bogus");
        CLIResult result = runner.run(BUILD);
        result.assertError("Invalid value for option 'KC_DB_ORM_MULTITENANT_TENANT_STORE': bogus. Expected values are (case insensitive): none, database, schema, discriminator");
    }

    private static CLIResult start(KeycloakRunner runner, String... options) {
        List<String> command = new ArrayList<>(List.of("start", "--optimized", "--http-enabled=true", "--hostname-strict=false",
                // IFEXISTS keeps H2 from creating the database, so the datasource of the unit cannot connect
                "--db-url-full-tenant-store=jdbc:h2:mem:tenant-store;IFEXISTS=TRUE",
                "--db-url-full-tenant-a=" + TENANT_URL.formatted("tenant-a"), "--db-username-tenant-a=sa", "--db-password-tenant-a=sa",
                "--db-url-full-tenant-b=" + TENANT_URL.formatted("tenant-b"), "--db-username-tenant-b=sa", "--db-password-tenant-b=sa"));
        command.addAll(List.of(options));
        return runner.run(command);
    }

    private static void assertReadiness(KeycloakRunner runner, int statusCode, String status) {
        // the management port
        runner.setRequestPort(9000);
        when().get("/health/ready").then().statusCode(statusCode).body("status", equalTo(status))
                .body("checks.find { it.name == 'Keycloak database connections async health check' }.status", equalTo(status));
    }

    private static List<String> listIds(String tenant) {
        return when().get(BASE + "/" + tenant).then().statusCode(200).extract().jsonPath().getList("", String.class);
    }
}
