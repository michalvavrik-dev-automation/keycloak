package org.keycloak.it.cli.dist;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.stream.Stream;

import org.keycloak.it.junit5.extension.CLIResult;
import org.keycloak.it.junit5.extension.DistributionTest;
import org.keycloak.it.junit5.extension.KeycloakRunner;
import org.keycloak.it.junit5.extension.RawDistOnly;
import org.keycloak.it.junit5.extension.StopServer.Mode;
import org.keycloak.it.junit5.extension.TestProvider;
import org.keycloak.it.utils.RawDistRootPath;
import org.keycloak.it.utils.RawKeycloakDistribution;
import org.keycloak.quarkus.runtime.configuration.mappers.DatabasePropertyMappers;

import com.acme.provider.configunit.ConfigUnitTestProvider;
import org.junit.jupiter.api.Test;

import static io.restassured.RestAssured.when;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A persistence unit defined through {@code db-jpa-packages-<datasource>}.
 */
@DistributionTest(stopServer = Mode.MANUAL)
@RawDistOnly(reason = "Containers are immutable")
@TestProvider(ConfigUnitTestProvider.class)
public class ConfigDefinedPersistenceUnitDistTest {

    private static final String UNIT = "my-store";
    private static final String ENTITY = "com.acme.provider.configunit.ConfigUnitEntity";
    private static final String[] BUILD_OPTIONS = { "--db=dev-file", "--db-kind-my-store=dev-mem", "--db-jpa-packages-my-store=com.acme.provider.configunit" };
    private static final String[] BUILD = concat(new String[] { "build" }, BUILD_OPTIONS);
    private static final String[] START_OPTIONS = { "--http-enabled=true", "--hostname-strict=false",
            // the unit has no schema migration, so the table of its entity is created with the connection, see
            // schemaManagementOfPersistenceUnit for Hibernate ORM creating it instead
            "--db-url-full-my-store=jdbc:h2:mem:my-store;DB_CLOSE_DELAY=-1;INIT=CREATE TABLE IF NOT EXISTS CONFIG_UNIT_ENTITY(ID VARCHAR(255) PRIMARY KEY)",
            "--db-username-my-store=sa", "--db-password-my-store=sa", "--log-level=org.hibernate.orm.jpa:debug" };
    private static final String[] START = concat(new String[] { "start", "--optimized" }, START_OPTIONS);
    // the datasource without the script of START_OPTIONS that creates the table of the entity
    private static final String[] START_WITHOUT_TABLE = { "start", "--optimized", "--http-enabled=true", "--hostname-strict=false",
            "--db-url-full-my-store=jdbc:h2:mem:my-store;DB_CLOSE_DELAY=-1", "--db-username-my-store=sa", "--db-password-my-store=sa" };
    // a start that rebuilds the server image if the build time options changed
    private static final String[] START_AUTO_BUILD = concat(concat(new String[] { "start" }, BUILD_OPTIONS), START_OPTIONS);
    private static final String[] RUNTIME_OPTIONS = { "--db-debug-jpql-my-store=true", "--db-log-slow-queries-threshold-my-store=1234", "--db-schema-my-store=PUBLIC" };
    // Quarkus logs it when it builds the server, for model classes that no persistence unit manages
    private static final String UNASSIGNED_MODEL_CLASSES_WARNING = "Could not find a suitable persistence unit for model classes/packages";

    @Test
    void persistenceUnitConfiguredThroughOptions(KeycloakRunner runner) {
        // the runtime options are ignored at build time
        CLIResult result = runner.run(concat(BUILD, RUNTIME_OPTIONS));
        assertBuilt(result);
        result.assertMessage("kc.db-debug-jpql-my-store");
        result.assertMessage("will be ignored during build time");

        // started without the runtime options, the unit exists and the runtime options are at their defaults
        result = runner.run(START);
        result.assertStarted();
        assertUnitDefined(result);
        Map<String, String> settings = settings(UNIT);
        assertEquals("org.keycloak.connections.jpa.dialect.KeycloakH2Dialect", settings.get("hibernate.dialect"));
        assertEquals("10000", settings.get("hibernate.log_slow_query"));
        assertNull(settings.get("hibernate.use_sql_comments"), settings.toString());
        assertNull(settings.get("hibernate.default_schema"), settings.toString());
        // the unset Hibernate ORM option leaves the Quarkus default, for the named and the default unit alike
        assertEquals("2048", settings.get("hibernate.query.plan_cache_max_size"));
        assertEquals("2048", settings("default").get("hibernate.query.plan_cache_max_size"));
        // the second-level cache is off, although the entity is cacheable
        assertEquals("false", settings.get("hibernate.cache.use_second_level_cache"));
        assertEquals("false", settings.get("hibernate.cache.use_query_cache"));
        // the unit keeps the identifier optimizer of Hibernate ORM, the default unit the one of Quarkus
        assertEquals("pooled", settings.get("hibernate.id.optimizer.pooled.preferred"));
        assertEquals("pooled-lo", settings("default").get("hibernate.id.optimizer.pooled.preferred"));
        runner.stop();

        // started with the runtime options, they reach the unit without a rebuild
        result = runner.run(concat(START, RUNTIME_OPTIONS));
        result.assertStarted();
        assertUnitDefined(result);
        result.assertNoStartupMessage("sets unsupported properties");
        settings = settings(UNIT);
        assertEquals("true", settings.get("hibernate.use_sql_comments"));
        assertEquals("1234", settings.get("hibernate.log_slow_query"));
        assertEquals("PUBLIC", settings.get("hibernate.default_schema"));
        runner.stop();
    }

    @Test
    void rawQuarkusPropertiesAndPersistence(KeycloakRunner runner, RawDistRootPath dist) throws IOException {
        Path quarkusProperties = dist.getDistRootPath().resolve("conf").resolve("quarkus.properties");
        try {
            // Hibernate ORM settings without a Keycloak option are set with the raw Quarkus properties, quoting the unit name
            Files.writeString(quarkusProperties, "quarkus.hibernate-orm.\"my-store\".jdbc.statement-batch-size=42\n" // build time
                    + "quarkus.hibernate-orm.\"my-store\".log.sql=true\n" // runtime
                    + "quarkus.hibernate-orm.\"my-store\".log.queries-slower-than-ms=777\n" // also mapped from a Keycloak option
                    + "quarkus.hibernate-orm.\"my-store\".unsupported-properties.\"hibernate.order_updates\"=true\n" // has no option
                    // Keycloak does not support the second-level cache, and the server does not include its JCache implementation
                    + "quarkus.hibernate-orm.\"my-store\".second-level-caching-enabled=true\n"
                    + "quarkus.hibernate-orm.jdbc.statement-batch-size=33\n", StandardCharsets.UTF_8); // the default unit
            assertBuilt(runner.run(BUILD));

            CLIResult result = runner.run(START);
            result.assertStarted();
            assertUnitDefined(result);
            Map<String, String> settings = settings(UNIT);
            assertEquals("42", settings.get("hibernate.jdbc.batch_size"));
            assertEquals("true", settings.get("hibernate.show_sql"));
            assertEquals("true", settings.get("hibernate.order_updates"));
            // a raw property wins over the default of the Keycloak option
            assertEquals("777", settings.get("hibernate.log_slow_query"));
            assertEquals("33", settings("default").get("hibernate.jdbc.batch_size"));
            // but not over the second-level cache that Keycloak turns off
            assertEquals("false", settings.get("hibernate.cache.use_second_level_cache"));

            // entities are persisted and read through the unit
            when().post("/realms/master/config-unit/" + UNIT + "/entities/b").then().statusCode(204);
            when().post("/realms/master/config-unit/" + UNIT + "/entities/a").then().statusCode(204);
            assertEquals(List.of("a", "b"), when().get("/realms/master/config-unit/" + UNIT + "/entities").then().statusCode(200).extract().jsonPath().getList("", String.class));
            runner.stop();

            // a Keycloak option wins over the raw property
            result = runner.run(concat(START, "--db-log-slow-queries-threshold-my-store=1234"));
            result.assertStarted();
            assertEquals("1234", settings(UNIT).get("hibernate.log_slow_query"));
            runner.stop();

            // Keycloak sets the properties of the unit with the quoted name, and Quarkus reads a unit in one form only
            Files.writeString(quarkusProperties, "quarkus.hibernate-orm.my-store.jdbc.statement-batch-size=42\n"
                    + "quarkus.hibernate-orm.my-store.log.sql=true\n", StandardCharsets.UTF_8);
            for (String[] command : List.of(BUILD, START)) {
                result = runner.run(command);
                result.assertError("The property 'quarkus.hibernate-orm.my-store.jdbc.statement-batch-size' does not quote the name of the persistence unit 'my-store'. "
                        + "Use 'quarkus.hibernate-orm.\"my-store\".jdbc.statement-batch-size' instead.");
                result.assertError("The property 'quarkus.hibernate-orm.my-store.log.sql' does not quote the name of the persistence unit 'my-store'. "
                        + "Use 'quarkus.hibernate-orm.\"my-store\".log.sql' instead.");
            }
        } finally {
            Files.deleteIfExists(quarkusProperties);
        }
    }

    @Test
    void hibernateOrmOptions(KeycloakRunner runner, RawDistRootPath dist) throws IOException {
        // db-orm-* options cannot be set on the command line and are not in the help
        CLIResult result = runner.run(concat(BUILD, "--db-orm-query-query-plan-cache-max-size-my-store=256"));
        result.assertError("Option: '--db-orm-query-query-plan-cache-max-size-my-store' cannot be set on the command line. "
                + "Set it with the environment variable 'KC_DB_ORM_QUERY_QUERY_PLAN_CACHE_MAX_SIZE_MY_STORE' or as 'db-orm-query-query-plan-cache-max-size-my-store' in the configuration file instead.");
        result = runner.run("start", "--help-all");
        result.assertNoMessageGiven("--db-schema", "db-orm-");

        // the properties generated into the server jar
        assertBuilt(runner.run(BUILD));
        Map<String, String> recorded = generatedHibernateOrmProperties(dist.getDistRootPath());
        assertEquals("build-time,unit,integer", recorded.get("quarkus.hibernate-orm.query.query-plan-cache-max-size"));
        assertEquals("run-time,unit,boolean", recorded.get("quarkus.hibernate-orm.log.sql"));
        assertEquals("build-time,global,boolean", recorded.get("quarkus.hibernate-orm.enabled"));
        assertFalse(recorded.containsKey("quarkus.hibernate-orm.unsupported-properties.*"), recorded.toString());

        // set through environment variables and the configuration file
        RawKeycloakDistribution rawDist = runner.getDistribution(RawKeycloakDistribution.class);
        runner.setEnvVar("KC_DB_ORM_QUERY_QUERY_PLAN_CACHE_MAX_SIZE", "512"); // a build time option
        runner.setEnvVar("KC_DB_ORM_LOG_SQL", "true"); // a run time option
        rawDist.setProperty("db-orm-query-query-plan-cache-max-size-my-store", "256");
        rawDist.setProperty("db-orm-log-sql-my-store", "true");
        rawDist.setProperty("db-orm-log-format-sql-my-store", "false"); // the Quarkus default is true
        rawDist.setProperty("db-orm-flush-mode-my-store", "commit"); // the default unit has no flush mode option
        try {
            // a build time option set after the build triggers a rebuild on start
            result = runner.run(START_AUTO_BUILD);
            result.assertMessage("Changes detected in configuration. Updating the server image.");
            result.assertNoStartupMessage(UNASSIGNED_MODEL_CLASSES_WARNING);
            result.assertStarted();
            assertUnitDefined(result);
            assertEquals("512", settings("default").get("hibernate.query.plan_cache_max_size"));
            assertEquals("256", settings(UNIT).get("hibernate.query.plan_cache_max_size"));
            // Quarkus applies the format setting only when SQL logging is on. Its default is true.
            assertEquals("true", settings("default").get("hibernate.show_sql"));
            assertEquals("true", settings("default").get("hibernate.format_sql"));
            assertEquals("true", settings(UNIT).get("hibernate.show_sql"));
            assertNull(settings(UNIT).get("hibernate.format_sql"));
            // the entity managers of the unit use the configured flush mode, those of the default unit always flush automatically
            assertEquals("COMMIT", settings(UNIT).get("entityManager.flushMode"));
            assertEquals("AUTO", settings("default").get("entityManager.flushMode"));
            runner.stop();

            // a run time option changes without a rebuild. Quarkus does not set show_sql when it is false.
            runner.setEnvVar("KC_DB_ORM_LOG_SQL", "false");
            result = runner.run(START);
            result.assertStarted();
            assertNull(settings("default").get("hibernate.show_sql"));
            assertEquals("true", settings(UNIT).get("hibernate.show_sql"));
            assertEquals("512", settings("default").get("hibernate.query.plan_cache_max_size"));
            runner.stop();

            // a changed build time option requires a build
            runner.setEnvVar("KC_DB_ORM_QUERY_QUERY_PLAN_CACHE_MAX_SIZE", "1024");
            result = runner.run(START);
            result.assertError("The following build time options have values that differ from what is persisted - the new values will NOT be used until another build is run: kc.db-orm-query-query-plan-cache-max-size");

            // validated with the type of the property
            runner.setEnvVar("KC_DB_ORM_QUERY_QUERY_PLAN_CACHE_MAX_SIZE", "many");
            result = runner.run(BUILD);
            result.assertError("Invalid value for option 'KC_DB_ORM_QUERY_QUERY_PLAN_CACHE_MAX_SIZE'");

            // no option enables the second-level cache, which Keycloak does not support
            runner.setEnvVar("KC_DB_ORM_QUERY_QUERY_PLAN_CACHE_MAX_SIZE", "512");
            runner.setEnvVar("KC_DB_ORM_SECOND_LEVEL_CACHING_ENABLED_MY_STORE", "true");
            result = runner.run(BUILD);
            result.assertError("Unknown option: 'db-orm-second-level-caching-enabled-my-store'.");
        } finally {
            rawDist.removeProperty("db-orm-query-query-plan-cache-max-size-my-store");
            rawDist.removeProperty("db-orm-log-sql-my-store");
            rawDist.removeProperty("db-orm-log-format-sql-my-store");
            rawDist.removeProperty("db-orm-flush-mode-my-store");
        }
    }

    @Test
    void schemaManagementOfPersistenceUnit(KeycloakRunner runner) {
        assertBuilt(runner.run(BUILD));

        // Hibernate ORM leaves the schema of the unit alone by default
        CLIResult result = runner.run(START_WITHOUT_TABLE);
        result.assertStarted();
        when().get("/realms/master/config-unit/" + UNIT + "/entities").then().statusCode(500);
        runner.stop();

        // a run time option, which needs no build
        runner.setEnvVar("KC_DB_ORM_SCHEMA_MANAGEMENT_STRATEGY_MY_STORE", "update");
        result = runner.run(START_WITHOUT_TABLE);
        result.assertStarted();
        when().post("/realms/master/config-unit/" + UNIT + "/entities/a").then().statusCode(204);
        assertEquals(List.of("a"), when().get("/realms/master/config-unit/" + UNIT + "/entities").then().statusCode(200).extract().jsonPath().getList("", String.class));
        runner.stop();
    }

    @Test
    void importScriptOfExtensionIsNotRunByDefault(KeycloakRunner runner, RawDistRootPath dist) throws IOException {
        // Quarkus sets hibernate.hbm2ddl.skip_default_import_file for the unit
        assertEquals(List.of(), entitiesAfterStartWithImportScript(runner, dist));
    }

    @Test
    void importScriptOfExtensionIsRunWithUnsupportedProperty(KeycloakRunner runner, RawDistRootPath dist) throws IOException {
        Path quarkusProperties = dist.getDistRootPath().resolve("conf").resolve("quarkus.properties");
        // quarkus.hibernate-orm.sql-load-script cannot name the file, because Quarkus looks it up in the archive of the
        // server only
        Files.writeString(quarkusProperties, "quarkus.hibernate-orm.\"my-store\".unsupported-properties.\"jakarta.persistence.sql-load-script-source\"=/import.sql\n",
                StandardCharsets.UTF_8);
        try {
            assertEquals(List.of("from-import-sql"), entitiesAfterStartWithImportScript(runner, dist));
        } finally {
            Files.deleteIfExists(quarkusProperties);
        }
    }

    @Test
    void persistenceUnitRequiresDbKind(KeycloakRunner runner) {
        CLIResult result = runner.run("build", "--db=dev-file", "--db-jpa-packages-my-store=com.acme.provider.configunit");
        result.assertError("Detected additional named datasources without a DB kind set, please specify: kc.db-kind-my-store");
    }

    @Test
    void persistenceUnitMustNotBeNamedAfterAProvider(KeycloakRunner runner) {
        // jpa is the id of several providers, which the persistence unit of that name would replace
        CLIResult result = runner.run("build", "--db=dev-file", "--db-kind-jpa=dev-mem", "--db-jpa-packages-jpa=com.acme.provider.configunit");
        result.assertError("The persistence unit of the datasource 'jpa' has the name of the datasource, and 'jpa' is already the ID of a provider "
                + "or the name of another persistence unit. Rename the datasource.");

        // Keycloak registers the flat-classpath theme resource provider after it has loaded the other providers
        result = runner.run("build", "--db=dev-file", "--db-kind-flat-classpath=dev-mem", "--db-jpa-packages-flat-classpath=com.acme.provider.configunit");
        result.assertError("The persistence unit of the datasource 'flat-classpath' has the name of the datasource, and 'flat-classpath' is already the ID of a provider "
                + "or the name of another persistence unit. Rename the datasource.");
    }

    @Test
    void persistenceUnitMustNotOverlapKeycloakPackages(KeycloakRunner runner) {
        CLIResult result = runner.run("build", "--db=dev-file", "--db-kind-my-store=dev-mem", "--db-jpa-packages-my-store=com.acme.provider.configunit,org.keycloak.models.jpa");
        result.assertError("The package 'org.keycloak.models.jpa' of the persistence unit 'my-store' overlaps with the package 'org.keycloak.models.jpa.entities' of the default persistence unit, "
                + "whose entities belong to the default persistence unit only. Set the 'kc.db-jpa-packages-my-store' option to the packages of the entities of your extension.");
    }

    @Test
    void persistenceUnitWithoutEntityIsReported(KeycloakRunner runner) {
        String warning = "The persistence unit 'my-store' has no entity";
        runner.run(BUILD).assertNoMessageGiven("Server configuration updated and persisted", warning);

        // a mistyped package
        CLIResult result = runner.run("build", "--db=dev-file", "--db-kind-my-store=dev-mem", "--db-jpa-packages-my-store=com.acme.provider.configunits");
        result.assertBuild();
        result.assertMessage(warning + ", because no class in the packages 'com.acme.provider.configunits' has the @Entity annotation. "
                + "Check the 'kc.db-jpa-packages-my-store' option. Entities outside these packages belong to the default persistence unit.");
    }

    @Test
    void persistenceUnitOfQuarkusPropertiesIsLeftToQuarkus(KeycloakRunner runner, RawDistRootPath dist) throws IOException {
        Path quarkusProperties = dist.getDistRootPath().resolve("conf").resolve("quarkus.properties");
        // Quarkus requires the packages of the default persistence unit as soon as another unit has packages. Keycloak
        // sets them only for the units that db-jpa-packages-<datasource> defines, so without them the build fails.
        Files.writeString(quarkusProperties, "quarkus.hibernate-orm.packages=" + String.join(",", DatabasePropertyMappers.DEFAULT_PERSISTENCE_UNIT_PACKAGES) + "\n"
                // without db-jpa-packages-other, and with a datasource of another name
                + "quarkus.hibernate-orm.\"other\".packages=com.acme.provider.configunit\n"
                + "quarkus.hibernate-orm.\"other\".datasource=my-store\n"
                // Keycloak turns the second-level cache off only for the units that db-jpa-packages-<datasource> defines.
                // With the Quarkus default the start fails, because the server lacks the JCache region factory.
                + "quarkus.hibernate-orm.\"other\".second-level-caching-enabled=false\n", StandardCharsets.UTF_8);
        try {
            CLIResult result = runner.run("build", "--db=dev-file", "--db-kind-my-store=dev-mem");
            // Keycloak neither validates the unit, which would fail the build for the name of its datasource, nor asks for
            // the db-jpa-packages-other option instead of the Quarkus property
            result.assertBuild();
            result.assertNoMessageGiven("Server configuration updated and persisted", "kc.db-jpa-packages-other");

            result = runner.run(START);
            result.assertStarted();
            result.assertNoStartupMessage("kc.db-jpa-packages-other");
            Map<String, PersistenceUnitInfo> units = PersistenceUnitInfo.parse(result.getOutput());
            assertNotNull(units.get("other"), "'other' PU info block should be present");
            assertTrue(units.get("other").managedClasses().contains(ENTITY), "the entity must be managed by the 'other' persistence unit");
            // Keycloak does not register the unit as a JPA connection provider
            when().get("/realms/master/config-unit/other/settings").then().statusCode(404);
            runner.stop();
        } finally {
            Files.deleteIfExists(quarkusProperties);
        }
    }

    private static void assertBuilt(CLIResult result) {
        result.assertNoMessageGiven("Server configuration updated and persisted", UNASSIGNED_MODEL_CLASSES_WARNING);
    }

    private static void assertUnitDefined(CLIResult result) {
        // the server is still running (manual stop mode), so only startup output assertions are available
        result.assertNoStartupMessage("Datasource 'my-store' is not active");
        Map<String, PersistenceUnitInfo> units = PersistenceUnitInfo.parse(result.getOutput());
        assertNotNull(units.get(UNIT), "'" + UNIT + "' PU info block should be present");
        assertNotNull(units.get("<default>"), "'<default>' PU info block should be present");
        assertTrue(units.get(UNIT).managedClasses().contains(ENTITY), "the entity must be managed by the '" + UNIT + "' persistence unit");
        assertFalse(units.get("<default>").managedClasses().contains(ENTITY), "the entity must not leak into the default persistence unit");
    }

    private static Map<String, String> settings(String unit) {
        return when().get("/realms/master/config-unit/" + unit + "/settings").then().statusCode(200).extract().jsonPath().getMap("", String.class, String.class);
    }

    private static List<String> entitiesAfterStartWithImportScript(KeycloakRunner runner, RawDistRootPath dist) throws IOException {
        // Hibernate ORM looks for the file at the root of the JAR by default, and TestProvider adds files to META-INF only
        try (FileSystem providerJar = FileSystems.newFileSystem(dist.getDistRootPath().resolve("providers").resolve(new ConfigUnitTestProvider().getName() + ".jar"))) {
            Files.writeString(providerJar.getPath("import.sql"), "INSERT INTO CONFIG_UNIT_ENTITY (ID) VALUES ('from-import-sql');\n", StandardCharsets.UTF_8);
        }
        assertBuilt(runner.run(BUILD));
        // Hibernate ORM runs an import script only when it creates the tables
        runner.setEnvVar("KC_DB_ORM_SCHEMA_MANAGEMENT_STRATEGY_MY_STORE", "drop-and-create");
        runner.run(START_WITHOUT_TABLE).assertStarted();
        List<String> entities = when().get("/realms/master/config-unit/" + UNIT + "/entities").then().statusCode(200).extract().jsonPath().getList("", String.class);
        runner.stop();
        return entities;
    }

    /**
     * The Hibernate ORM properties generated into the server jar, see {@code HibernateOrmProperties#RESOURCE}.
     */
    private static Map<String, String> generatedHibernateOrmProperties(Path dist) throws IOException {
        Path serverJar;
        try (Stream<Path> jars = Files.list(dist.resolve("lib").resolve("lib").resolve("main"))) {
            serverJar = jars.filter(jar -> jar.getFileName().toString().startsWith("org.keycloak.keycloak-quarkus-server-")).findFirst().orElseThrow();
        }
        try (JarFile jar = new JarFile(serverJar.toFile())) {
            JarEntry entry = jar.getJarEntry("META-INF/keycloak-hibernate-orm.properties");
            assertNotNull(entry, "the Hibernate ORM properties must be generated into " + serverJar);
            Properties properties = new Properties();
            try (InputStream in = jar.getInputStream(entry)) {
                properties.load(in);
            }
            Map<String, String> result = new java.util.HashMap<>();
            properties.stringPropertyNames().forEach(name -> result.put(name, properties.getProperty(name)));
            return result;
        }
    }

    private static String[] concat(String[] first, String... second) {
        List<String> args = new ArrayList<>(Arrays.asList(first));
        args.addAll(Arrays.asList(second));
        return args.toArray(new String[0]);
    }
}
