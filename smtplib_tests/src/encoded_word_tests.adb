with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib;
with Smtplib.Internal.Codecs.Base64;
with Smtplib.Internal.Codecs.Encoded_Words;

package body Encoded_Word_Tests is

   use Smtplib;
   package EW renames Smtplib.Internal.Codecs.Encoded_Words;
   package B64 renames Smtplib.Internal.Codecs.Base64;
   use type EW.Encoding_Choice;

   --  Repeat a raw byte sequence Count times as a String (UTF-8 octets).
   function Repeat (Seq : String; Count : Positive) return String is
      R : String (1 .. Seq'Length * Count);
   begin
      for K in 1 .. Count loop
         R ((K - 1) * Seq'Length + 1 .. K * Seq'Length) := Seq;
      end loop;
      return R;
   end Repeat;

   --  The octets of a String.
   function Bytes_Of (S : String) return Octet_Array is
      R : Octet_Array (1 .. S'Length);
   begin
      for I in S'Range loop
         R (R'First + (I - S'First)) := Octet (Character'Pos (S (I)));
      end loop;
      return R;
   end Bytes_Of;

   --  Two-byte "e-acute" (U+00E9) and four-byte "grinning face" (U+1F600).
   E_Acute : constant String := Character'Val (16#C3#) & Character'Val (16#A9#);
   Emoji   : constant String :=
     Character'Val (16#F0#) & Character'Val (16#9F#)
     & Character'Val (16#98#) & Character'Val (16#80#);

   --  The content between the "=?UTF-8?X?" prefix and the "?=" suffix.
   function Payload (W : String) return String is (W (W'First + 10 .. W'Last - 2));

   --  MIME-EW-001: pure ASCII selects Q and produces one word.
   procedure Test_Ascii_Q (T : in out Fixture) is
      pragma Unreferenced (T);
      L : constant EW.Word_List := EW.Encode ("Hello");
   begin
      Assert (EW.Chosen_Encoding ("Hello") = EW.Q_Encoding, "ASCII picks Q");
      Assert (EW.Word_Count (L) = 1, "one word");
      Assert (EW.Word (L, 1) = "=?UTF-8?Q?Hello?=", "expected encoded word");
      Assert (EW.Word_Count (EW.Encode ("")) = 0, "empty -> no words");
   end Test_Ascii_Q;

   --  MIME-EW-002: the RFC 2047 Q special set is encoded correctly. The leading
   --  ASCII run keeps Q the shorter (hence chosen) mechanism.
   procedure Test_Q_Specials (T : in out Fixture) is
      pragma Unreferenced (T);
      Text : constant String := Repeat ("a", 20) & " ?=_";
      L    : constant EW.Word_List := EW.Encode (Text);
   begin
      Assert (EW.Chosen_Encoding (Text) = EW.Q_Encoding, "Q is chosen");
      Assert (EW.Word_Count (L) = 1, "single word");
      --  space -> _, '?' -> =3F, '=' -> =3D, '_' -> =5F
      Assert (EW.Word (L, 1) = "=?UTF-8?Q?" & Repeat ("a", 20) & "_=3F=3D=5F?=",
              "Q special encoding");
   end Test_Q_Specials;

   --  MIME-EW-003: 8-bit-heavy input deterministically selects B.
   procedure Test_B_Selection (T : in out Fixture) is
      pragma Unreferenced (T);
      Text : constant String := Repeat (E_Acute, 4);
      L    : constant EW.Word_List := EW.Encode (Text);
   begin
      Assert (EW.Chosen_Encoding (Text) = EW.B_Encoding, "8-bit text picks B");
      Assert (EW.Word_Count (L) = 1, "one word");
      Assert (EW.Word (L, 1) (1 .. 10) = "=?UTF-8?B?", "uses B mechanism");
      Assert (B64.Decode (Payload (EW.Word (L, 1))) = Bytes_Of (Text),
              "B word decodes to the original bytes");
   end Test_B_Selection;

   --  MIME-EW-004: a multibyte character is never split across two words.
   procedure Test_No_Split (T : in out Fixture) is
      pragma Unreferenced (T);
      Text  : constant String := Repeat (Emoji, 30);   --  120 bytes, 3+ words
      L     : constant EW.Word_List := EW.Encode (Text);
      Total : Natural := 0;
   begin
      Assert (EW.Chosen_Encoding (Text) = EW.B_Encoding, "emoji picks B");
      Assert (EW.Word_Count (L) >= 2, "splits into several words");
      for I in 1 .. EW.Word_Count (L) loop
         Assert (EW.Word (L, I)'Length <= EW.Max_Word_Length, "word within 75");
         declare
            Decoded : constant Octet_Array := B64.Decode (Payload (EW.Word (L, I)));
         begin
            --  Each word holds a whole number of 4-byte characters.
            Assert (Decoded'Length mod 4 = 0, "word ends on a char boundary");
            Total := Total + Decoded'Length;
         end;
      end loop;
      Assert (Total = Text'Length, "all bytes accounted for");
   end Test_No_Split;

   --  MIME-EW-005: Q-encoded ASCII splits legally and is deterministic.
   procedure Test_Q_Split (T : in out Fixture) is
      pragma Unreferenced (T);
      Text : constant String := Repeat ("=", 100);   --  each '=' -> =3D
      L1   : constant EW.Word_List := EW.Encode (Text);
      L2   : constant EW.Word_List := EW.Encode (Text);
   begin
      Assert (EW.Word_Count (L1) >= 2, "long Q input splits");
      Assert (EW.Word_Count (L1) = EW.Word_Count (L2), "deterministic word count");
      for I in 1 .. EW.Word_Count (L1) loop
         Assert (EW.Word (L1, I)'Length <= EW.Max_Word_Length, "word within 75");
         Assert (EW.Word (L1, I) = EW.Word (L2, I), "deterministic content");
      end loop;
   end Test_Q_Split;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("MIME-EW-001: ASCII selects Q", Test_Ascii_Q'Access));
      Suite.Add_Test
        (Caller.Create ("MIME-EW-002: Q special set", Test_Q_Specials'Access));
      Suite.Add_Test
        (Caller.Create ("MIME-EW-003: deterministic B selection",
         Test_B_Selection'Access));
      Suite.Add_Test
        (Caller.Create ("MIME-EW-004: never split a char", Test_No_Split'Access));
      Suite.Add_Test
        (Caller.Create ("MIME-EW-005: legal Q split + determinism",
         Test_Q_Split'Access));
   end Add_Tests;

end Encoded_Word_Tests;
