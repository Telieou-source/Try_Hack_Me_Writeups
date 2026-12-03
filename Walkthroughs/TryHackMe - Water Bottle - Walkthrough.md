# TryHackMe: Water Bottle — Walkthrough

**Category:** OSINT
**Flag:** `THM{aquabest_639228721228}`

## The brief

> After returning to my hometown, I needed a water refill from a station I frequently used until 2014, but I've forgotten its name and contact number. I only remember that it is a twelve-digit contact number starting with 63922. While driving near Boni Avenue, I noticed a new water refilling establishment now stands where the original station used to be.

Flag format: `THM{<station name lowercase>_<contact number>}`

I pulled four constraints out of that:

- **Boni Avenue** is a major road in Mandaluyong, Metro Manila. The station is *near* it, not necessarily *on* it.
- **63922** is the Philippine country code (63) plus the 0922 mobile prefix, so the full number is 63-922-XXX-XXXX (12 digits).
- **"Until 2014"** pointed me at Google Street View history, since 2014 is one of the capture years for Metro Manila.
- **"A new station now stands where the original used to be"** meant I was looking for a storefront that is a water station today and was a *different* water station in 2014.

## Step 1 — Listing the current water stations around Boni Ave

I started by searching Google Maps for `water refilling station Boni Avenue` and pulling the result list with their coordinates. That gave me candidates on Boni Ave itself:

| Station | Address | Phone |
|---|---|---|
| Hydroyal Water Refilling Station | 614/616 Boni Ave | 0947 … |
| Qwynn Water Station | 617 Boni Ave | — |
| Water JAM Water Refilling Station | 505 Boni Ave | 0977 … |
| Water Market Water Station | 481 Boni Ave | landline |
| Grandeur Purified Drinking Water | 705 Boni Ave | 0945 … |

Hydroyal, Qwynn and Water JAM looked like the newest businesses, so I checked those first.

## Step 2 — Getting at Street View history without the 3D viewer

The Street View viewer in my browser rendered black (no WebGL), so I couldn't click through the time slider. Instead I used two Google endpoints directly:

1. Opening `https://www.google.com/maps/@?api=1&map_action=pano&viewpoint=<lat>,<lng>` redirects to the nearest panorama, and the panorama ID shows up in the URL after `!1s`.
2. The `maps/photometa/v1` endpoint for that panorama ID returns the date and ID of every past capture at that spot.
3. `streetviewpixels-pa.googleapis.com/v1/thumbnail?panoid=<id>&yaw=<deg>&pitch=<deg>&thumbfov=<deg>` renders a flat image from any panorama at any heading and zoom. (Negative pitch looks *up*.)

That let me compare the April 2014 capture with the 2026 capture at each candidate by working out the compass heading from the camera to the business.

## Step 3 — Dead ends on Boni Ave itself

**Hydroyal (614 Boni Ave):** The 2014 frame showed a green gate, a glass door and a grille, with no water signage. The 2026 frame of 614 Boni showed office tenants and no Hydroyal sign. Nothing pointed to a water station there in 2014, so I dropped it.

**Qwynn (617 Boni Ave):** This one looked promising at first. The 2024 frame showed the Qwynn sign, and in 2014 there was a blue sign beside "Help In Home Employment Agency" that read "YAH…" behind a tree. I moved to a neighbouring 2014 panorama to get a clean angle. It said **"YEHEY! Internet"**, an internet café, so I ruled Qwynn out.

![617 Boni Ave in 2014](images/water-bottle/04-617-boni-2014.jpg)
![Qwynn at the same building in 2024](images/water-bottle/05-617-boni-2024-qwynn.jpg)

**Water JAM (505 Boni Ave):** In 2014 the location was the Harber Bldg, with a "Now Hiring" banner and a recruitment agency's posters. Today it's a pet café. There was no water station in either year, so I dropped this one too.

![505 Boni Ave (Harber Bldg) in 2014](images/water-bottle/06-505-boni-2014.jpg)

At this point I realised "near Boni Avenue" probably meant a side street, not the avenue itself.

## Step 4 — Searching directories for an old 0922 number

I switched from imagery to old business directories and searched for water stations in the Boni area with a 0922 mobile number. One directory listing at contact.page stood out:

- **Aquabest – Mandaluyong, Boni**
- Unit D, Villa Maria Apartment, **31 Mayon Street**, Boni, Mandaluyong City
- Mobile `+63 922 872 1•••` (masked), mobile `+63 916 414 1•••`, landline `+63 2 531 6•••`

That gave me a name, a side street off Boni and a 63922 number. Before trusting it, I wanted the Street View history to back it up.

> Note for honesty: the search that turned up this directory also returned two public writeups of this room. I didn't follow them. Everything below was confirmed from Google Maps, Street View and the directory page itself.

## Step 5 — Confirming the "new station" at 31 Mayon St

On Google Maps, `water refilling station Mayon Street Mandaluyong` returned **Alkafresco Water Refilling Station** at *Unit D, Villa Maria, 31 Mayon St*. That's the same unit as the old Aquabest listing, so a newer water station really did occupy the original one's address.

## Step 6 — Street View: 2014 vs today

The nearest panorama to 31 Mayon St had captures from 2014-04, 2018, 2019, 2021, 2023, 2024 and 2026. The storefront sits due west of the camera (yaw ≈ 270°).

**April 2014:** an **AQUABEST Plus** sign over a shop with stacks of blue 5-gallon jugs in the window. The sign reads *"DELIVERY: 531-6570 • 0917-829-1014"*.

![31 Mayon St, April 2014 — Aquabest Plus](images/water-bottle/01-mayon-2014-aquabest.jpg)
![Close-up of the 2014 Aquabest sign](images/water-bottle/02-mayon-2014-sign.jpg)

**March 2026:** same building and same unit, now signed **"North Haven Water Station"**, still a water refilling station.

![31 Mayon St, March 2026 — same storefront](images/water-bottle/03-mayon-2026.jpg)

The landline on the 2014 sign (531-6570) matches the masked landline in the directory (531 6•••), which confirmed the directory listing and the storefront were the same business. The 0922 number wasn't painted on the sign, though, so the directory was the only source for it.

## Step 7 — Unmasking the number

The directory hides the last three digits of every number behind a Cloudflare "prove you're human" check. After that check was completed in the browser, the contact-details page showed:

- Landline **+63 2 531 6570** (matches the 2014 sign exactly)
- Mobile +63 916 414 1048
- Mobile **+63 922 872 1228**

![contact.page unlocked](images/water-bottle/07-contact-page-unlocked.png)

## Flag

Station name: `aquabest` · Number: `639228721228` (12 digits, starts with 63922)

```
THM{aquabest_639228721228}
```

## Takeaways

- "Near" a landmark is not "on" it. I burned time checking every station on Boni Ave before widening to the side streets.
- When the Street View viewer won't render, panorama IDs, `photometa` and the thumbnail endpoint still give you full time-travel imagery.
- Tie sources together with a shared detail. Here, the landline on the 2014 sign was the link that proved the directory entry described the same shop.
