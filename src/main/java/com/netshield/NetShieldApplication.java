package com.netshield;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.scheduling.annotation.EnableScheduling;

@SpringBootApplication
@EnableScheduling
public class NetShieldApplication {

    public static void main(String[] args) {
        SpringApplication.run(NetShieldApplication.class, args);
    }
}
