#!/bin/bash

URL="https://api-eus.qrypt.com/api/v1/quantum-entropy"
BEARER_TOKEN="eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6IjlkYjE3Y2E4ZjE4YzRmZTA5ZjQ2OTBjNzNjNTAyNTMzIn0.eyJleHAiOjE4MDA1MzIzODAsIm5iZiI6MTc2ODk5NjM4MCwiaXNzIjoiQVVUSCIsImlhdCI6MTc2ODk5NjM4MCwiZ3JwcyI6WyJQVUIiXSwiYXVkIjpbIlJQUyJdLCJybHMiOlsiUk5EVVNSIl0sImNpZCI6Ikl0ZzVpU2o4UUhOM0hnbktzMHF6SCIsImR2YyI6IjU2NGQyM2FhZGRmYzQzYzk4NDE0MzNiZTBjNzRhMjVlIiwianRpIjoiMDBlNDVmNDFmMmFlNDlkNWIyN2Y2ZTdmNDY1Y2FlYzgiLCJ0eXAiOjN9.Dn12qVFU56UD-vXeeTTS5SqxrIWFPsIb8wVYWP4Bb9XfgjhlQLCD24QLrn1nLvdsRwC_6PUI0rfLqC4PpAR4Cw"
entropy_stream=$(curl -s  -H "Authorization: Bearer ${BEARER_TOKEN}" "${URL}" | jq -r '.random[0]')
decoded_entropy_stream=$(echo ${entropy_stream} | base64 --decode)
number=$(od -An -t u4 <<<"$decoded_entropy_stream" | tr -d ' ')
echo ${number}
