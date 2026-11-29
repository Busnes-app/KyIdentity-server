U="${KY_TEST_POSTGRES_DSN:-$KYIDENTITY_TEST_DATABASE_URL}"
KYIDENTITY_TEST_DATABASE_URL= go test -race -count=1 -run 'TestPlatform|TestStaff' ./internal/api/ 2>&1 | grep -E '^(--- FAIL|ok|FAIL|panic)|^\s+\S+_test.go:' | head
KYIDENTITY_TEST_DATABASE_URL=$U go test -race -count=1 -run 'TestPlatform|TestStaff' ./internal/api/ 2>&1 | grep -E '^(--- FAIL|ok|FAIL|panic)|^\s+\S+_test.go:' | head
KYIDENTITY_TEST_DATABASE_URL=$U go test -count=1 -run 'TestCopyRoundTrip|Restore|Tenancy' ./internal/store/ 2>&1 | grep -E '^(--- FAIL|ok|FAIL|panic)|^\s+\S+_test.go:' | head
