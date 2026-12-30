package com.acme.provider.converter.entity;

import jakarta.persistence.Entity;
import jakarta.persistence.Id;

@Entity
public class ConvertedEntity {

    @Id
    private String id;

    private Boolean flag;

    public String getId() {
        return id;
    }

    public void setId(String id) {
        this.id = id;
    }

    public Boolean getFlag() {
        return flag;
    }

    public void setFlag(Boolean flag) {
        this.flag = flag;
    }
}
