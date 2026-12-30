package com.acme.provider.persistencexml;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;

@Entity
public class PersistenceXmlEntity {
    @Id
    private String id;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
}
