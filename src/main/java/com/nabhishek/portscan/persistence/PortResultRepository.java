package com.nabhishek.portscan.persistence;

import com.nabhishek.portscan.persistence.entity.PortResultEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;

import java.util.List;
import java.util.UUID;

public interface PortResultRepository extends JpaRepository<PortResultEntity, PortResultEntity.Key> {

    @Query("select p from PortResultEntity p where p.id.scanId = :scanId order by p.id.port, p.id.protocol")
    List<PortResultEntity> findByScanId(UUID scanId);
}
