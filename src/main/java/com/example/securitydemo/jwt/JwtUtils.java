package com.example.securitydemo.jwt;

import io.jsonwebtoken.*;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Component;

import javax.crypto.SecretKey;
import java.security.Key;
import java.util.Date;

@Component
public class JwtUtils {


    private static final Logger logger = LoggerFactory.getLogger(JwtUtils.class);

    @Value("${spring.app.jwtExpirationMs}")
    private int jwtExpirationMs;

    @Value("${spring.app.jwtSecret}")
    private String jwtSecret;

    // getting JWT from Header
    public  String  getJwtFromHeader(HttpServletRequest request){
        String bearerToken = request.getHeader("Authorization");
        logger.debug("Authorization Header: {}", bearerToken);
        if(bearerToken != null && bearerToken.startsWith("Bearer ")){
            return bearerToken.substring(7);// remove bearer prefix
        }
        return null;
    }
    // generating token from UserName
    public  String generateTokenFromUserName(UserDetails userDetails){
        String  username=userDetails.getUsername();
        return Jwts.builder()
                .subject(username)
                .issuedAt(new Date())
                .expiration(new Date((new Date().getTime()+jwtExpirationMs)))
                .signWith(key())
                .compact();
    }
    //getting username from JWTtoken
    public String getUserNameFromJWTToken(String token){
        return Jwts.parser()
                .verifyWith((SecretKey) key())
                .build().parseSignedClaims(token)
                .getPayload().getSubject();
    }
    // generate signing key
    public Key key(){
       return Keys.hmacShaKeyFor(
               Decoders.BASE64.decode(jwtSecret)
       );
    }
    // validate JWT token
    public boolean validateJwtToken(String authToken){
        try{
           System.out.println("validate");
           Jwts.parser().verifyWith((SecretKey) key())
                   .build().parseSignedClaims(authToken);
           return true;
        }catch(MalformedJwtException e){
            logger.error("Invalid JWT token:{}",e.getMessage());
        } catch(ExpiredJwtException exception){
            logger.error("Expired JWT token:{}",exception.getMessage());
        } catch(UnsupportedJwtException exception){
            logger.error("Unsupported JWT token:{}",exception.getMessage());
        }catch(IllegalArgumentException exception){
            logger.error("JWT claims string is empty:{}",exception.getMessage());
        }
        return false;
    }
}
