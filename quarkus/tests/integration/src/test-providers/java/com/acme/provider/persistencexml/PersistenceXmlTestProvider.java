package com.acme.provider.persistencexml;

import java.util.Map;

import org.keycloak.it.TestProvider;

/**
 * An extension that defines its persistence unit in a {@code META-INF/persistence.xml} file, which Keycloak ignores.
 */
public class PersistenceXmlTestProvider implements TestProvider {

    @Override
    public String getName() {
        return "persistence-xml-provider";
    }

    @Override
    public Class[] getClasses() {
        return new Class[] { PersistenceXmlEntity.class };
    }

    @Override
    public Map<String, String> getManifestResources() {
        return Map.of("persistence.xml", "persistence.xml");
    }
}
