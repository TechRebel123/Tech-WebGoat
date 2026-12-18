/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.httpbasics;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.Map;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AssignmentHints;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.owasp.webgoat.container.session.LessonSession;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@AssignmentHints({"http-basics.hints.http_basics_external.1"})
public class HttpBasicsExternal implements AssignmentEndpoint {
  private final LessonSession lessonSession;
  private final SecureRandom secureRandom;

  public HttpBasicsExternal(LessonSession lessonSession) {
    this.lessonSession = lessonSession;
    this.secureRandom = new SecureRandom();
  }

  @PostMapping("/HttpBasics/externalcheck")
  @ResponseBody
  public AttackResult completed(@RequestParam String code) {
    Object storedSecret = lessonSession.getValue("external_http_secret");
    if (storedSecret == null || code == null || code.isBlank()) {
      return failed(this)
          .feedback("You need to send the right request to /HttpBasics/external to get the secret!")
          .build();
    }

    // Invalidate secret after one check to prevent replay
    lessonSession.setValue("external_http_secret", null);

    boolean isValid =
        MessageDigest.isEqual(
            storedSecret.toString().getBytes(StandardCharsets.UTF_8),
            code.trim().getBytes(StandardCharsets.UTF_8));

    return isValid ? success(this).build() : failed(this).build();
  }

  @PutMapping(
      value = "/HttpBasics/external",
      consumes = MediaType.APPLICATION_JSON_VALUE,
      produces = MediaType.APPLICATION_JSON_VALUE)
  @ResponseBody
  public ResponseEntity<Map<String, String>> getSecretCode(@RequestBody Map<String, Object> body) {
    if (body == null || !(body.get("external") instanceof Boolean externalFlag) || !externalFlag) {
      return ResponseEntity.badRequest()
          .body(Map.of("error", "Invalid JSON payload"));
    }

    byte[] tokenBytes = new byte[16];
    secureRandom.nextBytes(tokenBytes);
    String secret = HexFormat.of().formatHex(tokenBytes);
    lessonSession.setValue("external_http_secret", secret);

    return ResponseEntity.ok().body(Map.of("secret_code", secret));
  }
}
