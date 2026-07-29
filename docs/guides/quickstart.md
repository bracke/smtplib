# Quickstart

Build a message, configure a submission securely, submit it, and inspect the
structured result. The complete, runnable version is
[`smtplib_examples/src/ex_basic_text.adb`](../../smtplib_examples/src/ex_basic_text.adb)
(it runs offline, so it needs no network and reports a connection failure by
design). Build and run it:

```sh
cd smtplib_examples && alr build && ./bin/ex_basic_text
```

The pieces, in order.

## 1. Build the message content (MIME)

```ada
Src  : aliased Mem.Memory_Source (Body_Bytes'Access);
Tree : constant MIME.Build_Result :=
  MIME.Make_Discrete (MIME.Text_Plain, MIME.CTE_7bit, Src'Unchecked_Access);
```

A leaf MIME entity references a **content source** (here an in-memory octet
array); the tree value stays bounded regardless of body size. See the
[MIME guide](mime-and-attachments.md).

## 2. Build and finalize the message

```ada
B : M.Message_Builder := M.New_Builder;
M.Set_From (B, ...);                    -- From: Alice <alice@example.com>
M.Add_To (B, Address ("bob@example.com"), Added);
M.Set_Subject (B, ...);                 -- Subject: Hello
M.Set_Mime_Root (B, MIME.Value (Tree));
M.Finalize (B, Clock, Ids, Bnd, Msg, O);   -- immutable Finalized_Message
```

`Finalize` freezes the message: its `Date`, `Message-ID`, and MIME boundaries
are computed **once** from the injected clock/id/boundary providers and never
regenerated, so a retry re-serializes byte-identically (invariant MIME-003).

## 3. Plan and serialize (optional, to inspect the wire form)

```ada
Plan : constant Ser.Plan_Outcome := Ser.Plan (Msg);
--  Ser.Serialize (Msg, Ser.Value (Plan), Sink, Ser.Default_Context, SO);
```

Planning is deterministic and does **no** I/O; serialization streams the bare
RFC 5322 octets into any `Octet_Sink`.

## 4. Configure the submission securely

```ada
Bld : Cfg.Configuration_Builder :=
  Cfg.Starttls_Submission ("smtp.example.com", "client.example");  -- port 587
Cfg.Set_Runtime (Bld, My_Runtime (Resolver, Connector, Tls_Backend, Provider));
CR := Cfg.Finalize (Bld);   -- validates; NO network activity
```

`Starttls_Submission` starts from the [secure defaults](../security/README.md).
`Finalize` validates locally and rejects contradictory policy; it never touches
the network. Attach the injected runtime backends first (see the
[TLS](tls.md) and [authentication](authentication.md) guides for the network,
TLS, and credential seams).

## 5. Submit

```ada
Sub.Submit_Message (Cfg.Value (CR), Msg, Ctx, Result);
```

`Submit_Message` derives the envelope from the message headers (see
[envelope vs message](../concepts/envelope-versus-message.md)), plans and
serializes into a repeatable source, opens a session, runs the transaction, and
drives the [retry policy](retry-and-duplicate-risk.md).

## 6. Inspect the structured result

Never treat the result as a Boolean. Inspect at least:

```ada
Sub.Outcome (Result)         -- Sub_Accepted / Sub_Partial / Sub_Unknown / ...
Sub.Confidence (Result)      -- delivery confidence (acceptance != delivery!)
Sub.Recipient_Outcome (Result, I)   -- per-recipient dispositions
Sub.Attempt_Count (Result)   -- one entry per attempt, with its retry decision
Sub.Warnings (Result)        -- non-fatal notices
Sub.Unsafe_Choices (Result)  -- any unsafe policy that was in effect
```

Read the [delivery-confidence guide](../concepts/delivery-confidence.md) before
you interpret `Sub_Accepted` — it means *accepted for handling*, not *delivered
to a mailbox*.
