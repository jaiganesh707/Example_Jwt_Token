package com.bezkoder.spring.jwt.mongodb.security.services;

import com.bezkoder.spring.jwt.mongodb.models.User;
public interface UserService {
    public User userRegister(User user)throws Exception;
}
