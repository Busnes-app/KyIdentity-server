R='TestPlatform|TestConcurrentOnboarding|TestDeadLinks|TestSharedLimiter|TestRateLimiter|TestHotWrites|TestArgon|Limit|Lockout|Session'
go test -count=1 -p 2 -run "$R" ./internal/api/ ./internal/store/ ./internal/store/pgdialect/ 2>&1 | grep -E '^(--- FAIL|    |ok|FAIL|panic)' | head -60
echo "=== PG"
KYIDENTITY_TEST_DATABASE_URL="$KY_TEST_POSTGRES_DSN" go test -count=1 -p 2 -run "$R" -v ./internal/api/ ./internal/store/ ./internal/store/pgdialect/ 2>&1 | grep -E '^(--- FAIL|    |ok|FAIL|panic)|hot_paths_test.go' | head -60
