Security

- **Sign-in answers take at least 250 ms (no schema change).** Sign-in, password recovery and link requests now answer after a fixed minimum time, whatever the name and the result. Waiting holds no database connection and ends when the browser leaves. Two new metrics, `kyidentity_name_answers_total` and `kyidentity_name_answers_late_total`, show how often an answer takes longer.
