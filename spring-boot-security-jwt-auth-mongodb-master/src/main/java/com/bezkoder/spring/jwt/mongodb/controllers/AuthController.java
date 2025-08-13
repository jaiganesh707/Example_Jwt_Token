package com.bezkoder.spring.jwt.mongodb.controllers;

import java.util.List;
import java.util.stream.Collectors;

import com.bezkoder.spring.jwt.mongodb.models.User;
import com.bezkoder.spring.jwt.mongodb.payload.request.RefreshToken;
import com.bezkoder.spring.jwt.mongodb.payload.request.TokenRefreshRequest;
import com.bezkoder.spring.jwt.mongodb.payload.response.TokenRefreshResponse;
import com.bezkoder.spring.jwt.mongodb.security.services.RefreshTokenService;
import com.bezkoder.spring.jwt.mongodb.security.services.UserService;
import jakarta.validation.Valid;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

import com.bezkoder.spring.jwt.mongodb.payload.request.LoginRequest;
import com.bezkoder.spring.jwt.mongodb.payload.response.JwtResponse;
import com.bezkoder.spring.jwt.mongodb.repository.UserRepository;
import com.bezkoder.spring.jwt.mongodb.security.jwt.JwtUtils;
import com.bezkoder.spring.jwt.mongodb.security.services.UserDetailsImpl;

@CrossOrigin(origins = "*", maxAge = 3600)
@RestController
@RequestMapping("/api/auth")
public class AuthController {
	@Autowired AuthenticationManager authenticationManager;
	@Autowired UserRepository userRepository;
	@Autowired private UserService userService;
	@Autowired PasswordEncoder encoder;
	@Autowired JwtUtils jwtUtils;
	@Autowired RefreshTokenService refreshTokenService;


	@PostMapping("/signin")
	public ResponseEntity<JwtResponse> authenticateUser(@Valid @RequestBody LoginRequest loginRequest) {

		Authentication authentication = authenticationManager.authenticate(
				new UsernamePasswordAuthenticationToken(loginRequest.getUsername(), loginRequest.getPassword()));

		SecurityContextHolder.getContext().setAuthentication(authentication);
		String jwt = jwtUtils.generateJwtToken(authentication);

		UserDetailsImpl userDetails = (UserDetailsImpl) authentication.getPrincipal();
		var refreshToken = refreshTokenService.createRefreshToken(userDetails.getId());

		List<String> roles = userDetails.getAuthorities().stream()
				.map(GrantedAuthority::getAuthority)
				.collect(Collectors.toList());
		return ResponseEntity.ok(new JwtResponse(jwt,
				refreshToken.getToken(),
				userDetails.getId(),
				userDetails.getUsername(),
				userDetails.getEmail(),
				roles));
	}

	@PostMapping("/refreshtoken")
	public ResponseEntity<TokenRefreshResponse> refreshtoken(@RequestBody TokenRefreshRequest request) {
		String requestRefreshToken = request.getRefreshToken();


		return refreshTokenService.findByToken(requestRefreshToken)
				.map(refreshTokenService::verifyExpiration)
				.map(RefreshToken::getUserId)
				.map(userId -> {
					// you may also load user by id to get username; if your username == email, adjust
					var userOpt = userRepository.findById(userId);
					if (userOpt.isEmpty()) {
						throw new RuntimeException("User not found for the refresh token");
					}
					String username = userOpt.get().getUsername();
					String newAccessToken = jwtUtils.generateTokenFromUsername(username);
					return ResponseEntity.ok(new TokenRefreshResponse(newAccessToken, requestRefreshToken));
				})
				.orElseThrow(() -> new RuntimeException("Refresh token not found. Please sign in again."));
	}

	@PostMapping("/signup")
	public ResponseEntity<User> registerUser(@Valid @RequestBody User user) {
		try {
			User responseRegister = userService.userRegister(user);
			return ResponseEntity.status(HttpStatus.CREATED).body(responseRegister);
		} catch (Exception e) {
			return ResponseEntity.status(HttpStatus.BAD_REQUEST).build();
		}
	}


	@PostMapping("/signout")
	public ResponseEntity<?> logoutUser(@RequestParam String userId) {
		refreshTokenService.deleteByUserId(userId);
		return ResponseEntity.ok("Log out successful!");
	}
}
