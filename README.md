# StudioSpace API

Express and MongoDB REST API for StudioSpace studio listings, user sessions, and workspace bookings.

## Run locally

1. Install dependencies with `npm install`.
2. Copy `.env.example` to `.env` and set `MONGODB_URI` and a random `JWT_SECRET` of at least 32 characters.
3. Optionally set `GOOGLE_CLIENT_ID` to enable Google sign-in and `CLIENT_ORIGIN` to the front-end origin.
4. Start the server with `npm start`.

The API listens on port `4000` by default. The browser session token is an HTTP-only cookie; clients should send requests with credentials enabled. Studio image URLs can be provided by the client after uploading images to a service such as imgbb.

## Routes

| Method | Route | Access | Purpose |
| --- | --- | --- | --- |
| POST | `/api/auth/register` | Public | Create an account and start a session |
| POST | `/api/auth/login` | Public | Sign in with email and password |
| POST | `/api/auth/google` | Public | Verify a Google ID token and start a session |
| POST | `/api/auth/logout` | Public | Clear the session cookie |
| GET | `/api/auth/me` | Signed in | Return the current user |
| GET | `/api/studios/featured` | Public | Return the six highest-rated/newest studios |
| GET | `/api/studios` | Public | Search/filter studios (`category`, `q`, `sort`, `limit`) |
| GET | `/api/studios/:id` | Public | Get a studio |
| GET | `/api/my-listings` | Signed in | List the current user's studios |
| POST | `/api/studios` | Signed in | Create a studio listing |
| PATCH | `/api/studios/:id` | Listing owner | Update a listing |
| DELETE | `/api/studios/:id` | Listing owner | Delete a listing |
| POST | `/api/bookings` | Signed in | Request a booking (initial status `Pending`) |
| GET | `/api/bookings` | Signed in | List the current user's bookings |
| PATCH | `/api/bookings/:id/cancel` | Booking owner | Cancel a pending booking |
| PATCH | `/api/bookings/:id/status` | Studio host | Confirm, complete, or cancel a booking |
| GET | `/api/studios/:id/bookings` | Studio owner | List bookings for a hosted studio |

Booking creation and host confirmation reject time ranges that overlap an existing confirmed booking. Mutations derive ownership from the signed session rather than trusting owner details in request bodies.

Run the API tests with `npm test`.
