package org.keycloak.it.cli.dist;

import java.util.List;

import org.keycloak.it.junit5.extension.CLIResult;
import org.keycloak.it.junit5.extension.DistributionTest;
import org.keycloak.it.junit5.extension.KeycloakRunner;
import org.keycloak.it.junit5.extension.RawDistOnly;
import org.keycloak.it.junit5.extension.TestProvider;

import com.acme.provider.persistencexml.PersistenceXmlTestProvider;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Keycloak ignores the {@code META-INF/persistence.xml} file of an extension, and warns about it when the server is built.
 */
@DistributionTest
@RawDistOnly(reason = "Containers are immutable")
@TestProvider(PersistenceXmlTestProvider.class)
public class PersistenceXmlDistTest {

    // the path of the distribution is in between
    private static final String WARNING_START = "Keycloak ignores the file jar:file:";
    private static final String WARNING_END = "/providers/persistence-xml-provider.jar!/META-INF/persistence.xml, because persistence units in "
            + "persistence.xml files are no longer supported. Define the persistence unit of the extension with the 'db-jpa-packages-<datasource>' option, "
            + "and replace the properties of the file with the 'db-orm-*-<datasource>' options. "
            + "Entities outside the packages of the 'db-jpa-packages-<datasource>' option belong to the default persistence unit. "
            + "Then remove the file from the extension.";

    @Test
    void persistenceXmlIgnoredWithWarning(KeycloakRunner runner) {
        CLIResult result = runner.run("build", "--db=dev-file");
        List<String> warnings = result.getOutput().lines().filter(line -> line.contains(WARNING_START) && line.contains(WARNING_END)).toList();
        assertEquals(1, warnings.size(), result.getOutput());
        assertTrue(warnings.get(0).contains("WARN"), warnings.get(0));
        result.assertBuild();

        result = runner.run("start", "--optimized", "--http-enabled=true", "--hostname-strict=false");
        result.assertStarted();
    }
}
