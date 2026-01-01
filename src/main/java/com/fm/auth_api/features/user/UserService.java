package com.fm.auth_api.features.user;


import com.fm.auth_api.features.user.model.Role;
import com.fm.auth_api.features.user.model.User;
import com.fm.auth_api.features.user.repository.RoleRepository;
import com.fm.auth_api.features.user.repository.UserRepository;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Set;

@Service
public class UserService implements UserDetailsService {

    private final UserRepository repository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder encoder;

    public UserService(UserRepository repository, RoleRepository roleRepository, PasswordEncoder encoder) {
        this.repository = repository;
        this.roleRepository = roleRepository;
        this.encoder = encoder;
    }

    @Transactional
    public User register(String name, String email, String rawPassword, Set<String> roleNames) {
        if (repository.existsByEmail(email)) {
            throw new IllegalArgumentException("E-mail já cadastrado");
        }
        User u = new User();
        u.setName(name);
        u.setEmail(email);
        u.setPasswordHash(encoder.encode(rawPassword));

        if (roleNames == null || roleNames.isEmpty()) {
            Role defaultRole = roleRepository.findByName("USER").orElseGet(() -> roleRepository.save(new Role("USER")));
            u.getRoles().add(defaultRole);
        } else {
            for (String rn : roleNames) {
                Role r = roleRepository.findByName(rn).orElseGet(() -> roleRepository.save(new Role(rn)));
                u.getRoles().add(r);
            }
        }

        return repository.save(u);
    }

    @Transactional
    public User update(Long id, String name, String email, String newPassword, Set<String> roleNames) {
        User u = repository.findById(id).orElseThrow(() -> new IllegalArgumentException("Usuário não encontrado"));
        if (email != null && !email.equals(u.getEmail())) {
            if (repository.existsByEmail(email)) {
                throw new IllegalArgumentException("E-mail já cadastrado");
            }
            u.setEmail(email);
        }
        if (name != null) u.setName(name);
        if (newPassword != null && !newPassword.isBlank()) {
            u.setPasswordHash(encoder.encode(newPassword));
        }
        if (roleNames != null) {
            u.getRoles().clear();
            for (String rn : roleNames) {
                Role r = roleRepository.findByName(rn).orElseGet(() -> roleRepository.save(new Role(rn)));
                u.getRoles().add(r);
            }
        }
        return repository.save(u);
    }

    public User findByEmail(String email) {
        return repository.findByEmail(email).orElseThrow(() -> new UsernameNotFoundException("Usuário não encontrado"));
    }

    @Override
    public UserDetails loadUserByUsername(String email) throws UsernameNotFoundException {
        User u = findByEmail(email);
        var authorities = u.getRoles().stream()
                .map(r -> "ROLE_" + r.getName())
                .map(org.springframework.security.core.authority.SimpleGrantedAuthority::new)
                .toList();

        return org.springframework.security.core.userdetails.User
                .withUsername(u.getEmail())
                .password(u.getPasswordHash())
                .authorities(authorities)
                .build();
    }
}

