/*
 * SPDX-FileCopyrightText: Copyright © 2014 WebGoat authors
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
package org.owasp.webgoat.lessons.httpproxies;

import static org.owasp.webgoat.container.assignments.AttackResultBuilder.failed;
import static org.owasp.webgoat.container.assignments.AttackResultBuilder.success;

import java.util.Set;
import org.owasp.webgoat.container.assignments.AssignmentEndpoint;
import org.owasp.webgoat.container.assignments.AttackResult;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class HttpBasicsInterceptRequest implements AssignmentEndpoint {

  private static final Set<String> ALLOWED_VALUES = Set.of("doesn't really matter");

  // Enforce POST only (GET is rejected with 405) and do not trust client-supplied headers
  @PostMapping("/HttpProxies/intercept-request")
  @ResponseBody
  public AttackResult completed(
      @RequestParam(value = "changeMe", required = false) String paramValue) {
    if (paramValue != null && ALLOWED_VALUES.contains(paramValue.trim())) {
      return success(this).feedback("http-proxies.intercept.success").build();
    }
    return failed(this).feedback("http-proxies.intercept.failure").build();
  }
}
