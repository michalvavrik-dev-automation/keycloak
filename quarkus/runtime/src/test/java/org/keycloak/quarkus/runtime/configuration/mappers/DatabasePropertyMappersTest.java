package org.keycloak.quarkus.runtime.configuration.mappers;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.keycloak.config.DatabaseOptions;
import org.keycloak.quarkus.runtime.configuration.HibernateOrmProperties;
import org.keycloak.quarkus.runtime.configuration.HibernateOrmProperties.HibernateOrmProperty;

import io.quarkus.hibernate.orm.deployment.HibernateOrmConfig;
import io.quarkus.hibernate.orm.runtime.HibernateOrmRuntimeConfig;
import io.smallrye.config.ConfigMappings;
import io.smallrye.config.ConfigMappings.ConfigClass;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class DatabasePropertyMappersTest {

    private static final Set<String> LISTED = Stream.of(DatabasePropertyMappers.HIBERNATE_ORM_PROPERTIES_NOT_EXPOSED,
            DatabasePropertyMappers.HIBERNATE_ORM_PROPERTIES_OF_NAMED_UNITS_ONLY).flatMap(Set::stream).collect(Collectors.toSet());

    private static final Set<String> LISTED_DEPRECATED_PROPERTIES = new TreeSet<>(Set.of("batch-fetch-size", "blocking",
            "database.generation", "database.generation.create-schemas", "database.generation.halt-on-error",
            "database.globally-quoted-identifiers", "dialect.storage-engine", "log-session-metrics", "log.bind-param", "max-fetch-depth",
            "metadata-builder-contributor", "multitenant-schema-datasource", "validation.enabled"));

    private static final Path HIBERNATE_ORM_OPTIONS_SNAPSHOT = Path.of("src/test/resources/hibernate-orm-options.txt");
    private static final Path HIBERNATE_ORM_OPTIONS_ACTUAL = Path.of("target/hibernate-orm-options.txt");

    // After a Quarkus rename, the old entry restricts nothing and the new name gets an option.
    @Test
    public void theListedHibernateOrmPropertiesExist() {
        Collection<HibernateOrmProperty> properties = HibernateOrmProperties.getProperties().values();
        LISTED.forEach(listed -> assertTrue(("Quarkus no longer has the Hibernate ORM property or group quarkus.hibernate-orm.%s, which DatabasePropertyMappers lists. "
                + "Replace it with its new name or remove it, and update the lists in docs/guides/server/db.adoc.").formatted(listed),
                properties.stream().anyMatch(property -> !DatabasePropertyMappers.matchesNone(property.suffix(), Set.of(listed)))));
    }

    // Quarkus deprecates a property when it adds the one that replaces it. The deprecated one stays listed, so only this
    // test notices that the new one is not listed.
    @Test
    public void theListedDeprecatedHibernateOrmPropertiesAreKnown() {
        Set<String> listedDeprecated = HibernateOrmProperties.getProperties().values().stream()
                .filter(HibernateOrmProperty::deprecated)
                .map(HibernateOrmProperty::suffix)
                .filter(suffix -> !DatabasePropertyMappers.matchesNone(suffix, LISTED))
                .collect(Collectors.toCollection(TreeSet::new));
        assertEquals("The deprecated Hibernate ORM properties that DatabasePropertyMappers lists changed. List the property that replaces a newly "
                + "deprecated one like the deprecated one. Then update LISTED_DEPRECATED_PROPERTIES and the lists in docs/guides/server/db.adoc.",
                LISTED_DEPRECATED_PROPERTIES, listedDeprecated);
    }

    // No deprecated property has an option now, but a later Quarkus version can deprecate a property that has one.
    @Test
    public void theOptionOfADeprecatedHibernateOrmPropertyIsDeprecated() {
        PropertyMapper<?> mapper = DatabasePropertyMappers.hibernateOrmMapper("db-orm-fetch-max-depth", Integer.class,
                new HibernateOrmProperty("quarkus.hibernate-orm.fetch.max-depth", true, true, Integer.class, true));
        assertEquals("Quarkus deprecated the property 'quarkus.hibernate-orm.fetch.max-depth'. Its documentation names the replacement.",
                mapper.getOption().getDeprecatedMetadata().orElseThrow().getNote());
    }

    // HibernateOrmProperties lists no property with a map key. Only this test notices that a Quarkus upgrade adds one whose
    // first segment HIBERNATE_ORM_PROPERTIES_WITH_MAP_KEY does not list.
    @Test
    public void theFirstSegmentsOfTheHibernateOrmPropertiesAreComplete() {
        Set<String> firstSegments = new TreeSet<>();
        for (Class<?> configRoot : List.of(HibernateOrmConfig.class, HibernateOrmRuntimeConfig.class)) {
            for (String name : ConfigMappings.getProperties(ConfigClass.configClass(configRoot, HibernateOrmProperties.PREFIX)).keySet()) {
                // "*" stands for the name of a named persistence unit
                if (name.startsWith(HibernateOrmProperties.PREFIX + ".") && !name.startsWith(HibernateOrmProperties.PREFIX + ".*")) {
                    firstSegments.add(name.substring(HibernateOrmProperties.PREFIX.length() + 1).split("[.\\[]", 2)[0]);
                }
            }
        }
        assertEquals("The first segments of the Quarkus Hibernate ORM properties differ from the ones that DatabasePropertyMappers derives. "
                + "Update HIBERNATE_ORM_PROPERTIES_WITH_MAP_KEY, which lists the ones of the properties with a map key.",
                firstSegments, DatabasePropertyMappers.getFirstSegmentsOfHibernateOrmProperties());
    }

    // A property that a Quarkus upgrade adds becomes an option unless DatabasePropertyMappers lists it. The snapshot turns
    // every change of the properties or of their options into a decision.
    @Test
    public void theHibernateOrmOptionsMatchTheSnapshot() throws IOException {
        PropertyMappers.reset();
        List<PropertyMapper<?>> mappers = Stream.concat(PropertyMappers.getMappers().stream(), PropertyMappers.getWildcardMappers().stream()).toList();
        List<String> actual = HibernateOrmProperties.getProperties().values().stream().map(property -> describe(property, mappers)).toList();
        Files.createDirectories(HIBERNATE_ORM_OPTIONS_ACTUAL.getParent());
        Files.writeString(HIBERNATE_ORM_OPTIONS_ACTUAL, String.join("\n", actual) + "\n");

        // readAllLines also accepts the \r\n line endings of a Windows checkout
        List<String> expected = Files.exists(HIBERNATE_ORM_OPTIONS_SNAPSHOT) ? Files.readAllLines(HIBERNATE_ORM_OPTIONS_SNAPSHOT, StandardCharsets.UTF_8) : List.of();
        if (!expected.equals(actual)) {
            fail(("The Quarkus Hibernate ORM properties, or the options that Keycloak exposes them as, differ from the snapshot %s:\n%s"
                    + "Decide for each added property whether to expose it with the db-orm-* options shown, to expose it for the persistence units "
                    + "of named datasources only (list it in HIBERNATE_ORM_PROPERTIES_OF_NAMED_UNITS_ONLY of DatabasePropertyMappers), or not to "
                    + "expose it (list it in HIBERNATE_ORM_PROPERTIES_NOT_EXPOSED). The lists in docs/guides/server/db.adoc may need the same update.\n"
                    + "When the differences are intended, replace the snapshot with the actual one: cp %s %s").formatted(
                    HIBERNATE_ORM_OPTIONS_SNAPSHOT.toAbsolutePath(), diff(expected, actual),
                    HIBERNATE_ORM_OPTIONS_ACTUAL.toAbsolutePath(), HIBERNATE_ORM_OPTIONS_SNAPSHOT.toAbsolutePath()));
        }
    }

    /**
     * The snapshot line of the property: its metadata, whether {@link DatabasePropertyMappers} lists it, and the options
     * of the registered mappers of the property, for the default persistence unit and for named datasources.
     */
    private static String describe(HibernateOrmProperty property, List<PropertyMapper<?>> mappers) {
        String namedUnitProperty = HibernateOrmProperties.PREFIX + ".\"<datasource>\"." + property.suffix();
        Set<String> exposedAs = new TreeSet<>();
        Set<String> setBy = new TreeSet<>();
        for (PropertyMapper<?> mapper : mappers) {
            if (property.name().equals(mapper.getTo()) || namedUnitProperty.equals(mapper.getTo())) {
                String option = mapper.getOption().getKey();
                (option.startsWith(DatabaseOptions.DB_ORM_PREFIX) ? exposedAs : setBy).add(option);
            }
        }
        List<String> disposition = new ArrayList<>();
        if (!DatabasePropertyMappers.matchesNone(property.suffix(), DatabasePropertyMappers.HIBERNATE_ORM_PROPERTIES_NOT_EXPOSED)) {
            disposition.add("not exposed");
        }
        if (!DatabasePropertyMappers.matchesNone(property.suffix(), DatabasePropertyMappers.HIBERNATE_ORM_PROPERTIES_OF_NAMED_UNITS_ONLY)) {
            disposition.add("named units only");
        }
        if (!exposedAs.isEmpty()) {
            disposition.add("exposed as " + String.join(", ", exposedAs));
        }
        if (!setBy.isEmpty()) {
            disposition.add("set by " + String.join(", ", setBy));
        }
        return "%s=%s,%s,%s%s -> %s".formatted(property.name(), property.buildTime() ? "build-time" : "run-time",
                property.perUnit() ? "unit" : "global", property.type().getSimpleName().toLowerCase(Locale.ROOT),
                property.deprecated() ? ",deprecated" : "", disposition.isEmpty() ? "no option" : String.join("; ", disposition));
    }

    private static String diff(List<String> expected, List<String> actual) {
        Map<String, String> expectedByProperty = byProperty(expected);
        Map<String, String> actualByProperty = byProperty(actual);
        Set<String> properties = new TreeSet<>(expectedByProperty.keySet());
        properties.addAll(actualByProperty.keySet());
        StringBuilder diff = new StringBuilder();
        for (String property : properties) {
            String before = expectedByProperty.get(property);
            String after = actualByProperty.get(property);
            if (before == null) {
                diff.append("added:   ").append(after).append('\n');
            } else if (after == null) {
                diff.append("removed: ").append(before).append('\n');
            } else if (!before.equals(after)) {
                diff.append("changed: ").append(before).append('\n').append("     to: ").append(after).append('\n');
            }
        }
        return diff.toString();
    }

    private static Map<String, String> byProperty(List<String> lines) {
        Map<String, String> result = new TreeMap<>();
        lines.forEach(line -> result.put(line.split("=", 2)[0], line));
        return result;
    }
}
