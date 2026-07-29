--  Smtplib.Internal.Secrets -- body. The only unit that touches raw secret
--  octets; every wipe goes through the non-elidable CryptoLib.Secure_Wipe.

with CryptoLib.Secure_Wipe;

package body Smtplib.Internal.Secrets is

   ---------------------------------------------------------------------------
   --  Wipe
   ---------------------------------------------------------------------------

   procedure Wipe (Buffer : in out Smtplib.Octet_Array) is
   begin
      if Buffer'Length > 0 then
         CryptoLib.Secure_Wipe.Wipe (Buffer'Address, Buffer'Length);
      end if;
   end Wipe;

   ---------------------------------------------------------------------------
   --  Finalize -- scrub owned storage on destruction
   ---------------------------------------------------------------------------

   overriding procedure Finalize (Item : in out Store) is
   begin
      if Item.Len > 0 then
         CryptoLib.Secure_Wipe.Wipe (Item.Data'Address, Item.Data'Length);
         Item.Len := 0;
      end if;
   end Finalize;

   ---------------------------------------------------------------------------
   --  Set / Clear
   ---------------------------------------------------------------------------

   procedure Set (Item : in out Secret; Bytes : Smtplib.Octet_Array) is
   begin
      --  Wipe the previous secret before overwriting, so no old plaintext
      --  survives in the tail beyond the new length.
      CryptoLib.Secure_Wipe.Wipe
        (Item.Keep.Data'Address, Item.Keep.Data'Length);
      Item.Keep.Len := Bytes'Length;
      for I in 0 .. Bytes'Length - 1 loop
         Item.Keep.Data (1 + I) := Bytes (Bytes'First + I);
      end loop;
   end Set;

   procedure Set (Item : in out Secret; Text : String) is
      Bytes : Smtplib.Octet_Array (1 .. Text'Length);
   begin
      for I in 0 .. Text'Length - 1 loop
         Bytes (1 + I) := Smtplib.Octet (Character'Pos (Text (Text'First + I)));
      end loop;
      Set (Item, Bytes);
      --  The transient copy of the plaintext must not linger.
      Wipe (Bytes);
   end Set;

   procedure Clear (Item : in out Secret) is
   begin
      CryptoLib.Secure_Wipe.Wipe
        (Item.Keep.Data'Address, Item.Keep.Data'Length);
      Item.Keep.Len := 0;
   end Clear;

   ---------------------------------------------------------------------------
   --  Read
   ---------------------------------------------------------------------------

   procedure Read
     (Item : Secret;
      Into : out Smtplib.Octet_Array;
      Last : out Natural) is
   begin
      Last := Into'First - 1;
      for I in 0 .. Item.Keep.Len - 1 loop
         Last := Into'First + I;
         Into (Last) := Item.Keep.Data (1 + I);
      end loop;
   end Read;

end Smtplib.Internal.Secrets;
