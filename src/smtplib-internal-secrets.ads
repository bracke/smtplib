--  Smtplib.Internal.Secrets -- the security-critical holder for authentication
--  secrets (passwords and bearer tokens).
--
--  A Secret is a limited, non-copyable byte holder for sensitive credential
--  material. It is deliberately minimal and enforces its secrecy by
--  construction (invariant AUTH-002):
--
--    * it is a LIMITED type, so it can never be copied or assigned -- a secret
--      exists in exactly one place and cannot be silently duplicated;
--    * it has NO imaging operation, NO To_String, NO "&" concatenation and NO
--      accessor that yields the raw bytes as a public String, so a secret can
--      never be rendered into a diagnostic, an error, a log line, a pool key,
--      or a fingerprint;
--    * its owned storage is WIPED (through the non-elidable CryptoLib.Secure_
--      Wipe) whenever it is re-assigned, explicitly cleared, or finalized, so
--      the plaintext does not linger in freed stack or heap frames.
--
--  The single controlled way to consume the bytes is Read, which copies them
--  into a caller-supplied working buffer that the caller is expected to scrub
--  with Wipe the instant it is done. This package is the ONLY unit that ever
--  touches raw secret octets; every mechanism reads through this interface and
--  never retains a copy of its own.
private with Ada.Finalization;

package Smtplib.Internal.Secrets is

   --  The largest secret (password or token) this holder stores. Bounded by
   --  construction (invariant CORE-003); over-length input is a caller error.
   Max_Secret_Length : constant := 4_096;

   subtype Secret_Length is Natural range 0 .. Max_Secret_Length;

   --  A limited, non-copyable secret. There is no way to observe its contents
   --  except Read; there is no imaging, no string conversion, and no equality.
   type Secret is limited private;

   --  How many secret octets are held.
   --  @param Item The secret to measure.
   --  @return The stored length.
   function Length (Item : Secret) return Secret_Length;

   --  Whether the secret holds no octets.
   --  @param Item The secret to test.
   --  @return True when Item is empty.
   function Is_Empty (Item : Secret) return Boolean;

   --  Store Bytes as the secret, first wiping any previous contents.
   --  @param Item The secret to (re)assign.
   --  @param Bytes The sensitive octets to hold.
   procedure Set (Item : in out Secret; Bytes : Smtplib.Octet_Array)
     with Pre => Bytes'Length <= Max_Secret_Length;

   --  Store the octets of Text as the secret, first wiping any previous
   --  contents. Text is interpreted one octet per character.
   --  @param Item The secret to (re)assign.
   --  @param Text The sensitive characters to hold.
   procedure Set (Item : in out Secret; Text : String)
     with Pre => Text'Length <= Max_Secret_Length;

   --  Wipe and empty the secret now, rather than waiting for finalization.
   --  @param Item The secret to clear.
   procedure Clear (Item : in out Secret);

   --  Copy the secret octets into a caller working buffer for immediate
   --  consumption. The caller MUST scrub Into with Wipe as soon as it is done.
   --  This is the sole reader; it is available only to internal library units.
   --  @param Item The secret to read.
   --  @param Into The working buffer receiving the octets.
   --  @param Last The last index written (Into'First - 1 when empty).
   procedure Read
     (Item : Secret;
      Into : out Smtplib.Octet_Array;
      Last : out Natural)
     with Pre => Into'Length >= Length (Item);

   --  Non-elidable scrub of a working buffer that held secret octets. Use it on
   --  every local buffer a Read filled, and on every intermediate that carried
   --  secret-derived material.
   --  @param Buffer The buffer to overwrite with zero.
   procedure Wipe (Buffer : in out Smtplib.Octet_Array);

private

   --  The wiping storage is a controlled component (rather than making Secret
   --  itself tagged) so the public view of Secret stays a plain limited private
   --  type with no dispatching surface. Finalize scrubs the octets.
   type Store is new Ada.Finalization.Limited_Controlled with record
      Len  : Secret_Length := 0;
      Data : Smtplib.Octet_Array (1 .. Max_Secret_Length) := [others => 0];
   end record;

   overriding procedure Finalize (Item : in out Store);

   type Secret is limited record
      Keep : Store;
   end record;

   function Length (Item : Secret) return Secret_Length is (Item.Keep.Len);

   function Is_Empty (Item : Secret) return Boolean is (Item.Keep.Len = 0);

end Smtplib.Internal.Secrets;
