package org.keycloak.it.cli.dist;

import org.keycloak.it.junit5.extension.DistributionTest;
import org.keycloak.it.junit5.extension.KeycloakRunner;
import org.keycloak.it.junit5.extension.RawDistOnly;
import org.keycloak.it.junit5.extension.TestProvider;

import com.acme.provider.converter.AutoApplyConverterTestProvider;
import org.junit.jupiter.api.Test;

/**
 * The build fails for a converter with {@code autoApply = true} of an extension that the default persistence unit manages,
 * because it would convert the attributes of the entities of Keycloak.
 */
@DistributionTest
@RawDistOnly(reason = "Containers are immutable")
@TestProvider(AutoApplyConverterTestProvider.class)
public class AutoApplyConverterDistTest {

    private static final String ERROR = "The converter 'com.acme.provider.converter.YesNoConverter' with 'autoApply = true' belongs to the default persistence unit, "
            + "where it would convert the attributes of the type 'java.lang.Boolean' in the entities of Keycloak. "
            + "List the package of the converter in the 'db-jpa-packages-<datasource>' option of the persistence unit that uses it, "
            + "or remove 'autoApply = true' and reference the converter with @Convert.";

    @Test
    void converterMustBeInThePackagesOfItsPersistenceUnit(KeycloakRunner runner) {
        // without a persistence unit for the extension
        runner.run("build", "--db=dev-file").assertError(ERROR);

        // the package of the entity only
        runner.run("build", "--db=dev-file", "--db-kind-my-store=dev-mem", "--db-jpa-packages-my-store=com.acme.provider.converter.entity").assertError(ERROR);

        // the package of the converter, whose sub-package holds the entity
        runner.run("build", "--db=dev-file", "--db-kind-my-store=dev-mem", "--db-jpa-packages-my-store=com.acme.provider.converter").assertBuild();
    }
}
