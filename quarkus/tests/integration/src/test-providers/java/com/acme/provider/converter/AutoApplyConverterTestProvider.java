package com.acme.provider.converter;

import org.keycloak.it.TestProvider;

import com.acme.provider.converter.entity.ConvertedEntity;

/**
 * An extension with a converter with {@code autoApply = true} outside the package of its entity.
 */
public class AutoApplyConverterTestProvider implements TestProvider {

    @Override
    public String getName() {
        return "auto-apply-converter-provider";
    }

    @Override
    public Class[] getClasses() {
        return new Class[] { ConvertedEntity.class, YesNoConverter.class };
    }
}
