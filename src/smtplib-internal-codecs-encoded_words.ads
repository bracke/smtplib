--  Smtplib.Internal.Codecs.Encoded_Words -- RFC 2047 encoded words for header
--  values.
--
--  A UTF-8 semantic string is encoded as one or more encoded words of the form
--  "=?UTF-8?Q?...?=" or "=?UTF-8?B?...?=". The mechanism is chosen
--  deterministically: the whole input is measured under both the Q and B
--  encodings and the shorter is used, with Q winning ties (it is more legible).
--  The result is returned as a bounded list of individual encoded-word tokens
--  so the header-folding layer can place the whitespace and line breaks between
--  them.
--
--  Two hard rules are enforced by construction. No encoded word exceeds 75
--  characters including its delimiters (RFC 2047 section 2). A multibyte UTF-8
--  character is never split across two encoded words: splitting always happens
--  on character boundaries, and for B-encoding each word independently base64s
--  a whole number of complete characters. Empty input yields an empty list.
with Smtplib.Text;

package Smtplib.Internal.Codecs.Encoded_Words with SPARK_Mode => Off is

   pragma Preelaborate;

   --  The maximum length of a single encoded word, including delimiters.
   Max_Word_Length : constant := 75;

   --  The maximum number of encoded words a single value may produce.
   Max_Words : constant := 128;

   --  Which transfer mechanism an encoded word uses.
   type Encoding_Choice is (Q_Encoding, B_Encoding);

   --  A bounded, immutable list of encoded-word tokens.
   type Word_List is private;

   --  How many encoded words the list holds.
   --  @param L The list to measure.
   --  @return The word count (0 .. Max_Words).
   function Word_Count (L : Word_List) return Natural
     with Post => Word_Count'Result <= Max_Words;

   --  The encoded word at Index, delimiters included.
   --  @param L The list to read.
   --  @param Index The one-based position.
   --  @return The encoded word (length at most Max_Word_Length).
   function Word (L : Word_List; Index : Positive) return String
     with Pre  => Index <= Word_Count (L),
          Post => Word'Result'Length <= Max_Word_Length;

   --  The mechanism Encode selects for Text, by the deterministic shorter-wins
   --  rule (Q on ties).
   --  @param Text The UTF-8 semantic string.
   --  @return The chosen encoding.
   function Chosen_Encoding (Text : String) return Encoding_Choice;

   --  Encode a UTF-8 semantic string as a list of RFC 2047 encoded words.
   --  @param Text The UTF-8 semantic string (empty yields an empty list).
   --  @return The encoded-word list.
   function Encode (Text : String) return Word_List
     with Post => Word_Count (Encode'Result) <= Max_Words;

private

   package Word_Storage is new Smtplib.Text.Bounded (Max_Word_Length);

   type Word_Array is array (1 .. Max_Words) of Word_Storage.Bounded_String;

   type Word_List is record
      Count : Natural := 0;
      Items : Word_Array := [others => Word_Storage.Empty];
   end record;

   function Word_Count (L : Word_List) return Natural is (L.Count);

   function Word (L : Word_List; Index : Positive) return String is
     (Word_Storage.To_String (L.Items (Index)));

end Smtplib.Internal.Codecs.Encoded_Words;
