/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.httpbasics;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import java.security.SecureRandom;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AssignmentHints;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.owasp.webgoat.container.session.LessonSession;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
@AssignmentHints({
  "http-basics.hints.http_basic_form.1",
  "http-basics.hints.http_basic_form.2",
  "http-basics.hints.http_basic_form.3"
})
public class HttpBasicsForm implements AssignmentEndpoint {

  private static final String SESSION_MAGIC_KEY = "http_basics_expected_magic";
  private static final SecureRandom SECURE_RANDOM = new SecureRandom();
  private final LessonSession lessonSession;

  public HttpBasicsForm(LessonSession lessonSession) {
    this.lessonSession = lessonSession;
  }

  @GetMapping("/HttpBasics/challenge")
  @ResponseBody
  public String generateChallenge() {
    String expectedMagic = String.valueOf(SECURE_RANDOM.nextInt(100) + 1);
    lessonSession.setValue(SESSION_MAGIC_KEY, expectedMagic);
    return expectedMagic;
  }

  @PostMapping("/HttpBasics/attack2")
  @ResponseBody
  public AttackResult completed(
      @RequestParam String answer,
      @RequestParam String magic_answer) {
    Object storedMagic = lessonSession.getValue(SESSION_MAGIC_KEY);
    if (storedMagic == null) {
      return failed(this).feedback("http-basics.magic").build();
    }

    // Consume the one-time server challenge so it cannot be replayed
    lessonSession.setValue(SESSION_MAGIC_KEY, null);

    if (!"POST".equalsIgnoreCase(answer != null ? answer.trim() : "")) {
      return failed(this).feedback("http-basics.incorrect").build();
    }
    if (!storedMagic.toString().equals(magic_answer != null ? magic_answer.trim() : "")) {
      return failed(this).feedback("http-basics.magic").build();
    }
    return success(this).build();
  }
}
