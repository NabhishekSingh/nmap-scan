package com.nabhishek.portscan.persistence;

import com.nabhishek.portscan.persistence.entity.HostEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.util.Optional;

public interface HostRepository extends JpaRepository<HostEntity, Long> {

    Optional<HostEntity> findByTarget(String target);

    /** "Insert if new" in one statement, so two requests for the same new target can't both insert. */
    @Modifying
    @Query(value = "INSERT INTO host (target, target_type) VALUES (:target, :targetType) ON CONFLICT (target) DO NOTHING",
            nativeQuery = true)
    int insertIfAbsent(String target, String targetType);
}
