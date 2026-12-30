package org.keycloak.quarkus.deployment;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import jakarta.persistence.AttributeConverter;
import jakarta.persistence.Converter;
import jakarta.persistence.Transient;

import org.jboss.jandex.Index;
import org.jboss.jandex.Indexer;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.objectweb.asm.AnnotationVisitor;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.Type;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests {@link KeycloakProcessor#checkDefaultUnitConverters}.
 */
public class AutoApplyConverterTest {

    // The converters and the entity have no JPA class annotation, because the @QuarkusTest classes of this module take every
    // class of the test sources as a class of the server. The index adds the annotation of the converters.

    enum Status {
        ACTIVE
    }

    // a value type of the extension
    static class Money {
    }

    // stands for an entity of Keycloak
    static class KeycloakEntity {
        static final Duration TIMEOUT = Duration.ZERO;
        String id;
        boolean enabled;
        Integer count;
        Set<Instant> timestamps;
        Map<Long, Status> statuses;
        @Transient
        UUID cached;
        transient Locale locale;
    }

    abstract static class Base<X, Y> implements AttributeConverter<X, Y> {
        @Override
        public Y convertToDatabaseColumn(X attribute) {
            return null;
        }

        @Override
        public X convertToEntityAttribute(Y dbData) {
            return null;
        }
    }

    static class BooleanConverter extends Base<Boolean, String> {
    }

    static class NumberConverter extends Base<Number, String> {
    }

    static class ComparableConverter extends Base<Comparable<?>, String> {
    }

    static class AnyConverter<T> extends Base<T, String> {
    }

    static class InstantConverter extends Base<Instant, String> {
    }

    static class LongConverter extends Base<Long, String> {
    }

    static class StatusConverter extends Base<Status, String> {
    }

    static class MoneyConverter extends Base<Money, String> {
    }

    static class SetConverter extends Base<Set<Instant>, String> {
    }

    static class DurationConverter extends Base<Duration, String> {
    }

    static class UuidConverter extends Base<UUID, String> {
    }

    static class LocaleConverter extends Base<Locale, String> {
    }

    static class ExplicitConverter extends Base<Boolean, String> {
    }

    abstract static class AbstractConverter extends Base<Boolean, String> {
    }

    private static final String ERROR = "The converter '%s' with 'autoApply = true' belongs to the default persistence unit, where it would convert the attributes "
            + "of the type '%s' in the entities of Keycloak. List the package of the converter in the 'db-jpa-packages-<datasource>' option of the persistence unit "
            + "that uses it, or remove 'autoApply = true' and reference the converter with @Convert.";

    private static Index index;

    @BeforeAll
    static void index() throws IOException {
        Indexer indexer = new Indexer();
        // Integer stands for the classes that the computing index resolves beyond the classes of the providers
        for (Class<?> type : List.of(KeycloakEntity.class, Base.class, AttributeConverter.class, Integer.class)) {
            indexer.indexClass(type);
        }
        for (Class<?> converter : List.of(BooleanConverter.class, NumberConverter.class, ComparableConverter.class, AnyConverter.class,
                InstantConverter.class, LongConverter.class, StatusConverter.class, MoneyConverter.class, SetConverter.class, DurationConverter.class,
                UuidConverter.class, LocaleConverter.class, AbstractConverter.class)) {
            indexConverter(indexer, converter, true);
        }
        indexConverter(indexer, ExplicitConverter.class, false);
        index = indexer.complete();
    }

    private static void indexConverter(Indexer indexer, Class<?> converter, boolean autoApply) throws IOException {
        ClassWriter writer = new ClassWriter(0);
        try (InputStream classFile = converter.getResourceAsStream("/" + converter.getName().replace('.', '/') + ".class")) {
            new ClassReader(classFile).accept(writer, 0);
        }
        AnnotationVisitor annotation = writer.visitAnnotation(Type.getDescriptor(Converter.class), true);
        if (autoApply) {
            annotation.visit("autoApply", true);
        }
        annotation.visitEnd();
        indexer.index(new ByteArrayInputStream(writer.toByteArray()));
    }

    /**
     * @param converters the converters that the default persistence unit manages next to the entity of Keycloak
     */
    private static Optional<String> check(Class<?>... converters) {
        // the unit also manages annotated packages
        List<String> managed = new ArrayList<>(List.of(KeycloakEntity.class.getName(), "org.example.annotated"));
        for (Class<?> converter : converters) {
            managed.add(converter.getName());
        }
        return KeycloakProcessor.checkDefaultUnitConverters(index, index, managed, KeycloakEntity.class.getName()::equals);
    }

    private static void assertReported(Class<?> converter, Class<?> type) {
        assertEquals(ERROR.formatted(converter.getName(), type.getName()), check(converter).orElseThrow());
    }

    @Test
    public void converterOfAnAttributeTypeOfKeycloakIsReported() {
        // the boxed type of an attribute
        assertReported(BooleanConverter.class, Boolean.class);
        // a superclass and an interface of the type of an attribute, also as the bound of a type variable
        assertReported(NumberConverter.class, Number.class);
        assertReported(ComparableConverter.class, Comparable.class);
        assertReported(AnyConverter.class, Object.class);
        // the type of a collection element and of a map key
        assertReported(InstantConverter.class, Instant.class);
        assertReported(StatusConverter.class, Status.class);
        assertReported(LongConverter.class, Long.class);
        // next to converters that match no attribute
        assertEquals(ERROR.formatted(LongConverter.class.getName(), Long.class.getName()),
                check(MoneyConverter.class, LongConverter.class, ExplicitConverter.class).orElseThrow());
    }

    @Test
    public void otherConvertersAreAccepted() {
        // the type of no attribute, of a collection, and of a field that is not persistent
        assertTrue(check(MoneyConverter.class, SetConverter.class, DurationConverter.class, UuidConverter.class, LocaleConverter.class).isEmpty());
        // without auto-apply, and a class that Hibernate ORM does not register
        assertTrue(check(ExplicitConverter.class, AbstractConverter.class).isEmpty());
        // a converter of another persistence unit, which the default persistence unit does not manage
        assertTrue(check().isEmpty());
        // a converter of Keycloak
        assertTrue(KeycloakProcessor.checkDefaultUnitConverters(index, index,
                List.of(KeycloakEntity.class.getName(), BooleanConverter.class.getName()), name -> true).isEmpty());
    }
}
