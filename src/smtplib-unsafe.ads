--  Smtplib.Unsafe -- the traceable vocabulary of deliberately unsafe choices
--  and the specific opt-in acknowledgement tokens (section 45).
--
--  The library exposes no broad "unsafe mode". Instead, each specific unsafe
--  capability is an explicit, named choice the caller must opt into, and every
--  such choice is carried through the result layers so its use stays traceable.
--  Two of the concrete unsafe constructors already live in the layer that owns
--  the risk they concern -- TLS without verification in Smtplib.Tls.Unsafe, and
--  the opaque pre-validated header field in Smtplib.Headers.Unsafe. The proxy
--  Basic-over-cleartext opt-in from Phase 13 is consolidated here as the
--  traceable Proxy_Basic_Over_Cleartext choice (Smtplib.Proxies records it in its
--  settings). The submission-layer opt-ins -- permitting plaintext
--  authentication, declaring a raw serialized message trusted, and acknowledging
--  duplicate-delivery risk on a retry-after-unknown -- are the acknowledgement
--  tokens introduced below.
--
--  An acknowledgement token defaults to "not acknowledged": the secure default
--  is never to opt in. A token is turned on only by calling its explicit
--  constructor, and it carries the set of unsafe choices it enables so a
--  configuration or a submission result can harvest and surface them. A
--  successful operation must never erase the evidence that unsafe policy was in
--  effect (section 4).
package Smtplib.Unsafe is

   pragma Pure;

   --  A specific, deliberately unsafe capability the caller may opt into
   --  (section 45). Each corresponds to an unsafe constructor or acknowledgement.
   type Unsafe_Choice is
     (Tls_Without_Verification,
      --  Establish TLS without verifying the peer certificate or hostname.
      Plaintext_Authentication_Permitted,
      --  Permit an authentication mechanism that sends a reusable secret in
      --  the clear (a password mechanism over a plaintext transport).
      Trusted_Raw_Message,
      --  Treat a caller-supplied raw serialized message as already valid.
      Duplicate_Risk_Retry_Acknowledged,
      --  Acknowledge that retrying after an unknown outcome risks duplicate
      --  delivery.
      Opaque_Prevalidated_Header_Field,
      --  Insert a single opaque header field the caller asserts is valid.
      Proxy_Basic_Over_Cleartext);
      --  Send HTTP Basic proxy credentials over an unencrypted proxy connection
      --  (the Phase-13 proxy opt-in, consolidated here so it is traceable
      --  through the configuration and result layers).

   --  The set of unsafe choices in effect. Configurations and results carry a
   --  value of this type so unsafe usage is traceable through every layer.
   --  Predefined array logical operators ("or", "and", "not") give set union,
   --  intersection, and complement.
   type Unsafe_Choice_Set is array (Unsafe_Choice) of Boolean;

   --  No unsafe choice enabled: the secure default.
   No_Unsafe_Choices : constant Unsafe_Choice_Set := [others => False];

   --  Whether the set enables no unsafe choice at all.
   --  @param Set The set to inspect.
   --  @return True when nothing is enabled.
   function Is_Empty (Set : Unsafe_Choice_Set) return Boolean is
     (Set = No_Unsafe_Choices);

   --  Whether a specific choice is enabled in the set.
   --  @param Set The set to inspect.
   --  @param Choice The choice to test.
   --  @return True when Choice is enabled.
   function Contains
     (Set : Unsafe_Choice_Set; Choice : Unsafe_Choice) return Boolean is
     (Set (Choice));

   --  The singleton set enabling exactly one choice.
   --  @param Choice The single choice to enable.
   --  @return A set with only Choice enabled.
   function Only (Choice : Unsafe_Choice) return Unsafe_Choice_Set is
     ([for C in Unsafe_Choice => C = Choice]);

   ---------------------------------------------------------------------------
   --  Duplicate-risk retry acknowledgement (section 38, 45)
   ---------------------------------------------------------------------------

   --  An explicit acknowledgement that a retry after an UNKNOWN acceptance is
   --  permitted despite the duplicate-delivery risk it carries. This is the only
   --  thing that lets the retry driver override the "never retry after unknown
   --  acceptance" default (section 4); it is opt-in and never the default. A
   --  default value is NOT acknowledged.
   type Duplicate_Risk_Retry is private;

   --  The default, un-acknowledged token: retry-after-unknown stays refused.
   No_Duplicate_Risk_Retry : constant Duplicate_Risk_Retry;

   --  Acknowledge the duplicate-delivery risk of a retry-after-unknown. The
   --  returned token enables the Duplicate_Risk_Retry_Acknowledged choice.
   --  @return An acknowledged token.
   function Acknowledge_Duplicate_Risk_Retry return Duplicate_Risk_Retry;

   --  Whether the token acknowledges the duplicate-delivery risk.
   --  @param Token The token to inspect.
   --  @return True once acknowledged.
   function Is_Acknowledged (Token : Duplicate_Risk_Retry) return Boolean;

   --  The unsafe choices the token enables (empty when not acknowledged).
   --  @param Token The token to inspect.
   --  @return The enabled choices.
   function Choices (Token : Duplicate_Risk_Retry) return Unsafe_Choice_Set;

   ---------------------------------------------------------------------------
   --  Plaintext-authentication permission (section 4, 45)
   ---------------------------------------------------------------------------

   --  An explicit permission to authenticate with a reusable secret over a
   --  transport that is not encrypted. Without it, configuring authentication on
   --  a plaintext endpoint is a configuration contradiction (section 4:
   --  "plaintext password authentication forbidden"). A default value does NOT
   --  permit it.
   type Plaintext_Auth_Permission is private;

   --  The default, un-permitting token: plaintext authentication stays refused.
   No_Plaintext_Auth_Permission : constant Plaintext_Auth_Permission;

   --  Permit plaintext authentication. The returned token enables the
   --  Plaintext_Authentication_Permitted choice.
   --  @return A permitting token.
   function Permit_Plaintext_Authentication return Plaintext_Auth_Permission;

   --  Whether the token permits plaintext authentication.
   --  @param Token The token to inspect.
   --  @return True once permitted.
   function Is_Permitted (Token : Plaintext_Auth_Permission) return Boolean;

   --  The unsafe choices the token enables (empty when not permitted).
   --  @param Token The token to inspect.
   --  @return The enabled choices.
   function Choices (Token : Plaintext_Auth_Permission) return Unsafe_Choice_Set;

   ---------------------------------------------------------------------------
   --  Trusted-raw-message declaration (section 45)
   ---------------------------------------------------------------------------

   --  An explicit declaration that a caller-supplied raw serialized message is
   --  already valid and may be submitted without the library re-validating its
   --  structure. A default value does NOT declare trust.
   type Trusted_Raw_Message_Assertion is private;

   --  The default, un-trusting token: a raw message is not declared trusted.
   No_Trusted_Raw_Message : constant Trusted_Raw_Message_Assertion;

   --  Declare a raw serialized message trusted. The returned token enables the
   --  Trusted_Raw_Message choice.
   --  @return A trusting token.
   function Declare_Trusted_Raw_Message return Trusted_Raw_Message_Assertion;

   --  Whether the token declares the raw message trusted.
   --  @param Token The token to inspect.
   --  @return True once declared trusted.
   function Is_Trusted (Token : Trusted_Raw_Message_Assertion) return Boolean;

   --  The unsafe choices the token enables (empty when not trusted).
   --  @param Token The token to inspect.
   --  @return The enabled choices.
   function Choices (Token : Trusted_Raw_Message_Assertion) return Unsafe_Choice_Set;

private

   type Duplicate_Risk_Retry is record
      Acknowledged : Boolean := False;
   end record;

   No_Duplicate_Risk_Retry : constant Duplicate_Risk_Retry :=
     (Acknowledged => False);

   function Acknowledge_Duplicate_Risk_Retry return Duplicate_Risk_Retry is
     (Acknowledged => True);

   function Is_Acknowledged (Token : Duplicate_Risk_Retry) return Boolean is
     (Token.Acknowledged);

   function Choices (Token : Duplicate_Risk_Retry) return Unsafe_Choice_Set is
     (if Token.Acknowledged
      then Only (Duplicate_Risk_Retry_Acknowledged)
      else No_Unsafe_Choices);

   type Plaintext_Auth_Permission is record
      Permitted : Boolean := False;
   end record;

   No_Plaintext_Auth_Permission : constant Plaintext_Auth_Permission :=
     (Permitted => False);

   function Permit_Plaintext_Authentication return Plaintext_Auth_Permission is
     (Permitted => True);

   function Is_Permitted (Token : Plaintext_Auth_Permission) return Boolean is
     (Token.Permitted);

   function Choices
     (Token : Plaintext_Auth_Permission) return Unsafe_Choice_Set is
     (if Token.Permitted
      then Only (Plaintext_Authentication_Permitted)
      else No_Unsafe_Choices);

   type Trusted_Raw_Message_Assertion is record
      Trusted : Boolean := False;
   end record;

   No_Trusted_Raw_Message : constant Trusted_Raw_Message_Assertion :=
     (Trusted => False);

   function Declare_Trusted_Raw_Message return Trusted_Raw_Message_Assertion is
     (Trusted => True);

   function Is_Trusted (Token : Trusted_Raw_Message_Assertion) return Boolean is
     (Token.Trusted);

   function Choices
     (Token : Trusted_Raw_Message_Assertion) return Unsafe_Choice_Set is
     (if Token.Trusted
      then Only (Trusted_Raw_Message)
      else No_Unsafe_Choices);

end Smtplib.Unsafe;
