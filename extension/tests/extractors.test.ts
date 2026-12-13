import { describe, expect, it } from "vitest";
import { extractVisibleLinks } from "../src/content/link-extractor";
import { extractPageSnapshot } from "../src/content/page-extractor";

function parseHtmlDoc(html: string): Document {
  return new DOMParser().parseFromString(html, "text/html");
}

describe("Page and link DOM extraction", () => {
  it("extracts title, visible text, links, and context while excluding scripts, hidden, and password fields", () => {
    const doc = parseHtmlDoc(
      `<!doctype html>
      <html>
        <head><title>Summer Software Internship — Acme Careers</title></head>
        <body>
          <script>window.__secret = "otp=999999";</script>
          <style>.hidden { display: none; }</style>
          <main>
            <h1>Software Engineering Internship</h1>
            <p>Stipend: Rs 30,000/month. Apply using the official portal below.</p>
            <input type="password" value="hunter2" />
            <input type="hidden" value="session_secret_xyz" />
            <div hidden>Do not extract hidden text</div>
            <div aria-hidden="true">Aria hidden text</div>
            <div style="display: none">Inline hidden text</div>
            <a href="/apply/intern">Apply Now</a>
            <a href="https://forms.example.com/submit">External Form</a>
            <a href="javascript:alert(1)">Bad JS Link</a>
            <a href="#top">Jump</a>
            <a href="/apply/intern">Duplicate Apply</a>
          </main>
        </body>
      </html>`,
    );

    const snapshot = extractPageSnapshot(doc, "https://careers.acme.example/internships");
    expect(snapshot.pageTitle).toBe("Summer Software Internship — Acme Careers");
    expect(snapshot.detectedContext).toBe("internship_opportunity");
    expect(snapshot.textContent).toContain("Software Engineering Internship");
    expect(snapshot.textContent).not.toContain("otp=999999");
    expect(snapshot.textContent).not.toContain("hunter2");
    expect(snapshot.textContent).not.toContain("session_secret_xyz");
    expect(snapshot.textContent).not.toContain("Do not extract hidden text");
    expect(snapshot.textContent).not.toContain("Aria hidden text");
    expect(snapshot.textContent).not.toContain("Inline hidden text");

    expect(snapshot.extractedLinks).toEqual([
      { url: "https://careers.acme.example/apply/intern", anchor_text: "Apply Now" },
      { url: "https://forms.example.com/submit", anchor_text: "External Form" },
    ]);
  });

  it("truncates oversized page text to MAX_PAGE_TEXT_LENGTH", () => {
    const bigText = "word ".repeat(5000);
    const doc = parseHtmlDoc(`<html><head><title>Large</title></head><body><p>${bigText}</p></body></html>`);

    const snapshot = extractPageSnapshot(doc, "https://example.org/");
    expect(snapshot.textTruncated).toBe(true);
    expect(snapshot.textContent.length).toBeLessThanOrEqual(15_000);
  });

  it("handles empty pages and caps extracted links at 50", () => {
    const emptyDoc = parseHtmlDoc("<html><body></body></html>");
    const emptySnap = extractPageSnapshot(emptyDoc, "https://empty.example/");
    expect(emptySnap.textContent).toBe("");
    expect(emptySnap.extractedLinks).toEqual([]);

    const manyLinks = Array.from(
      { length: 75 },
      (_, i) => `<a href="https://example.org/item/${i}">Item ${i}</a>`,
    ).join("");
    const linksDoc = parseHtmlDoc(`<html><body>${manyLinks}</body></html>`);
    const links = extractVisibleLinks(linksDoc, "https://example.org/");
    expect(links.length).toBe(50);
  });

  it("classifies Gmail event confirmations and Gmail inbox views without recruitment false positives", () => {
    const bookingDoc = parseHtmlDoc(
      `<html><head><title>Booking Confirmation - Summit 2026 - user@gmail.com - Gmail</title></head>
      <body><p>Congratulations! Your booking ID EVT-123 is confirmed. 2 seats selected at Venue: City Hall.</p></body></html>`,
    );
    const bookingSnap = extractPageSnapshot(
      bookingDoc,
      "https://mail.google.com/mail/u/0/#inbox/FMfcgz",
    );
    expect(bookingSnap.detectedContext).toBe("event_confirmation");

    const inboxDoc = parseHtmlDoc(
      `<html><head><title>Inbox (4) - user@gmail.com - Gmail</title></head>
      <body><nav>Compose Inbox Starred Snoozed Drafts</nav></body></html>`,
    );
    const inboxSnap = extractPageSnapshot(inboxDoc, "https://mail.google.com/mail/u/0/#inbox");
    expect(inboxSnap.detectedContext).toBe("email_inbox");
  });

  it("focuses on [role=main] and preserves spacing across block/table cells in heavy Gmail DOM", () => {
    const navFiller = Array.from(
      { length: 60 },
      (_, i) => `<a href="https://mail.google.com/mail/u/0/#label/L${i}">Label_${i}_${"x".repeat(320)}</a>`,
    ).join("");

    const realGmailDoc = parseHtmlDoc(
      `<!doctype html>
      <html>
        <head>
          <title>Ticket Summary - Music Fest - user@gmail.com - Gmail</title>
          <style>.gmail-hidden-menu { display: none; }</style>
        </head>
        <body>
          <div class="gmail-hidden-menu">Hidden popup menu template text</div>
          <nav role="navigation">Compose Inbox Starred Snoozed Sent Drafts ${navFiller}</nav>
          <div role="main">
            <h2><div>Booking</div><div>Summary</div></h2>
            <div><span>Your ticket</span><span>is confirmed</span></div>
            <table>
              <tr><td>Ticket #</td><td>EVT-4410</td></tr>
              <tr><td>Event Date</td><td>July 12, 2026</td></tr>
            </table>
            <a href="https://events.example/pass/4410">View Ticket</a>
          </div>
        </body>
      </html>`,
    );

    const snap = extractPageSnapshot(
      realGmailDoc,
      "https://mail.google.com/mail/u/0/#inbox/FMfcgzGtw",
    );
    expect(snap.detectedContext).toBe("event_confirmation");
    expect(snap.textContent).toContain("Ticket #");
    expect(snap.textContent).toContain("EVT-4410");
    expect(snap.textContent).toContain("Your ticket is confirmed");
    expect(snap.textContent).not.toContain("Label_59_");
    expect(snap.extractedLinks[0]?.url).toBe("https://events.example/pass/4410");
  });

  it("extracts Gmail sender DOM metadata while excluding logged-in owner and recipient emails", () => {
    const gmailReferralDoc = parseHtmlDoc(
      `<!doctype html>
      <html>
        <head><title>INTERN VISION REFERRAL PROGRAM - owner.user@gmail.com - Gmail</title></head>
        <body>
          <header>
            <a aria-label="Google Account: Owner User (owner.user@gmail.com)">Account</a>
          </header>
          <div role="main">
            <h3>
              <span class="gD" email="thirumala@internvision.in" name="Thirumala">Thirumala</span>
              to <span class="g2" email="yashasvi.recipient@gmail.com">Yashasvi</span>
            </h3>
            <div><span>Yashasvi</span><span>Refer a friend</span></div>
            <p>Paid training program: Total program fee is ₹3,500. Pay ₹2,000 at registration.</p>
            <p>Earn ₹800 referral reward per successful enrolment.</p>
            <a href="https://forms.gle/internVisionRef">Register</a>
          </div>
        </body>
      </html>`,
    );

    const snap = extractPageSnapshot(
      gmailReferralDoc,
      "https://mail.google.com/mail/u/0/#inbox/FMfcgzReferral",
    );
    expect(snap.detectedContext).toBe("referral_program");
    expect(snap.senderEmail).toBe("thirumala@internvision.in");
    expect(snap.senderName).toBe("Thirumala");
    expect(snap.accountOwnerRedacted).toBe(true);
    expect(snap.pageTitle).not.toContain("owner.user@gmail.com");
  });

  it("prioritizes Gmail outer sender span over quoted body attribution and keeps split financial labels", () => {
    const gmailForwardedDoc = parseHtmlDoc(
      `<!doctype html>
      <html>
        <head><title>INTERN VISION REFERRAL PROGRAM - owner.user@gmail.com - Gmail</title></head>
        <body>
          <div role="main">
            <h3>
              <span class="gD" email="johankingsley23@gmail.com" name="Johan Kingsley">Johan Kingsley</span>
            </h3>
            <div class="gmail_quote">
              <div>Thirumala reddy &lt;thirumala@internvision.in&gt;</div>
              <div><b>Total program fee:</b><span>₹3,500.</span></div>
              <div>Pay ₹2,000 at registration. Remaining ₹1,500 payable later.</div>
              <div>Earn ₹800 for each successful referral.</div>
            </div>
          </div>
        </body>
      </html>`,
    );

    const snap = extractPageSnapshot(
      gmailForwardedDoc,
      "https://mail.google.com/mail/u/0/#inbox/FMfcgzFwd",
    );
    expect(snap.senderEmail).toBe("johankingsley23@gmail.com");
    expect(snap.textContent).toContain("thirumala@internvision.in");
    expect(snap.textContent).toContain("₹3,500");
    expect(snap.textContent).toContain("₹800");
  });

  it("ignores LinkedIn nav chrome and classifies SaaS playbook posts as website instead of job_opportunity", () => {
    const linkedinPlaybookDoc = parseHtmlDoc(
      `<!doctype html>
      <html>
        <head><title>The SaaS Playbook — Founders 44 | LinkedIn</title></head>
        <body>
          <nav>Home My Network Jobs Messaging Notifications</nav>
          <main>
            <article>
              <h1>B2B SaaS Playbook: Metrics &amp; Benchmarks</h1>
              <p>Founders 44 share key takeaways on full-time team compensation and growth frameworks.</p>
              <p>Users 44 case study and benchmark guide.</p>
            </article>
          </main>
        </body>
      </html>`,
    );

    const snap = extractPageSnapshot(
      linkedinPlaybookDoc,
      "https://www.linkedin.com/posts/founder-saas-playbook-activity-123",
    );
    expect(snap.detectedContext).toBe("website");
    expect(snap.textContent).not.toContain("My Network Jobs Messaging");
    expect(snap.textContent).toContain("B2B SaaS Playbook");
  });
});
