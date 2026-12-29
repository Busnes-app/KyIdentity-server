Fixed

- **Two hours to finish a guided signup, and a page that says what to do when it stops.** Billing
  may give a new customer up to two hours instead of 30 minutes, and the setup page now waits 20
  minutes for the next step instead of 10, so it outlasts a mailed code. When the page can't go
  on, it says whether signing in continues the setup or whether to sign up again.
  `KYIDENTITY_SIGNUP_URL` (multi-tenant, https, optional) names the page it links to.
