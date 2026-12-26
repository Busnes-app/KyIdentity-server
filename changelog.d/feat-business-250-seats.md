Changed

- **An organisation on the shared install has at most 250 seats (hosted; was 1,000).** Larger organisations get their own Enterprise install, which has no such limit. The platform API answers `400 invalid_max_seats` above 250, and the staff page stops there too. An organisation that already has more keeps its seats, but the next change to its seats or storage must bring it to 250 or fewer.
