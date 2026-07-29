--  Smtplib.Internal.Codecs.Folding -- RFC 5322 section 2.2.3 header folding.
--
--  A header field is presented as its field name plus an ordered list of atomic
--  tokens -- words, encoded words, addresses, each of which must never be split.
--  The folder joins them with single spaces and inserts folds (CRLF followed by
--  a single space) only at those inter-token points, keeping physical lines at
--  or below a preferred soft limit (78) and never above a hard maximum (998
--  octets, excluding CRLF). Grammar awareness lives in how the caller tokenizes
--  (for example attaching a structured-field comma to the token it follows);
--  the folder guarantees only that it never breaks inside a token.
--
--  Folding is deterministic: the same field name and tokens always produce the
--  same output. When a field cannot be folded legally -- an atomic token longer
--  than the hard limit, or output that would overrun the bounded buffer -- the
--  folder fails with a typed error rather than emitting an illegal fold.
package Smtplib.Internal.Codecs.Folding with SPARK_Mode => Off is

   pragma Preelaborate;

   --  The most tokens a single field may carry.
   Max_Tokens : constant := 256;

   --  The largest total token octets a field may carry.
   Max_Total_Octets : constant := 8192;

   --  The largest folded output, in octets.
   Max_Folded : constant := 12_288;

   --  The default preferred soft line limit (RFC 5322 recommends 78).
   Default_Soft_Limit : constant := 78;

   --  The hard maximum line length, excluding CRLF (RFC 5322).
   Hard_Limit_Max : constant := 998;

   subtype Line_Limit is Positive range 1 .. Hard_Limit_Max;

   ---------------------------------------------------------------------------
   --  Token list
   ---------------------------------------------------------------------------

   --  A bounded, immutable list of atomic tokens.
   type Token_List is private;

   --  The empty token list.
   Empty_Token_List : constant Token_List;

   --  Return a copy of List with Token appended. If a bound is exceeded the
   --  list is marked overflowed and Fold will reject it.
   --  @param List The list to extend.
   --  @param Token The atomic token (never split by folding).
   --  @return A copy of List with Token appended.
   function Add (List : Token_List; Token : String) return Token_List;

   --  How many tokens the list holds.
   --  @param List The list to measure.
   --  @return The token count.
   function Token_Count (List : Token_List) return Natural;

   --  Whether a bound was exceeded while building the list.
   --  @param List The list to inspect.
   --  @return True when the list overflowed.
   function Overflowed (List : Token_List) return Boolean;

   ---------------------------------------------------------------------------
   --  Folding
   ---------------------------------------------------------------------------

   --  Why a fold failed.
   type Fold_Error is
     (No_Error,
      Unbreakable_Token,      --  a token cannot fit within the hard limit
      Field_Name_Invalid,     --  the field name is empty or malformed
      Token_List_Overflow,    --  the token list exceeded a bound
      Output_Too_Large);      --  the folded field exceeded Max_Folded

   --  The outcome of a fold: on success the folded field, otherwise an error.
   type Fold_Result is private;

   --  Whether the fold succeeded.
   --  @param R The result to inspect.
   --  @return True when R carries a folded field.
   function Is_Success (R : Fold_Result) return Boolean;

   --  The failure reason (No_Error on success).
   --  @param R The result to inspect.
   --  @return The error.
   function Error_Of (R : Fold_Result) return Fold_Error;

   --  The folded field, including inserted CRLFs but no trailing CRLF. Only
   --  valid on success.
   --  @param R The result to read.
   --  @return The folded field.
   function Value (R : Fold_Result) return String
     with Pre => Is_Success (R);

   --  Fold a header field. On success no physical line exceeds Hard_Limit.
   --  @param Field_Name The header field name (no colon, no whitespace).
   --  @param Tokens The ordered atomic tokens.
   --  @param Soft_Limit The preferred maximum line length.
   --  @param Hard_Limit The absolute maximum line length.
   --  @return The fold outcome.
   function Fold
     (Field_Name : String;
      Tokens     : Token_List;
      Soft_Limit : Line_Limit := Default_Soft_Limit;
      Hard_Limit : Line_Limit := Hard_Limit_Max) return Fold_Result
     with Pre => Soft_Limit <= Hard_Limit;

   --  The length of the longest CRLF-delimited line in S, excluding the CRLF.
   --  @param S The folded text to measure.
   --  @return The longest line length.
   function Longest_Line (S : String) return Natural;

private

   type Span is record
      First : Positive := 1;
      Last  : Natural := 0;
   end record;

   type Span_Array is array (1 .. Max_Tokens) of Span;

   type Token_List is record
      Buffer   : String (1 .. Max_Total_Octets) := [others => ' '];
      Used     : Natural := 0;
      Count    : Natural := 0;
      Spans    : Span_Array := [others => (1, 0)];
      Overflow : Boolean := False;
   end record;

   Empty_Token_List : constant Token_List :=
     (Buffer   => [others => ' '],
      Used     => 0,
      Count    => 0,
      Spans    => [others => (1, 0)],
      Overflow => False);

   type Fold_Result (Ok : Boolean := False) is record
      case Ok is
         when True =>
            Len  : Natural := 0;
            Text : String (1 .. Max_Folded) := [others => ' '];
         when False =>
            Err  : Fold_Error := No_Error;
      end case;
   end record;

   function Token_Count (List : Token_List) return Natural is (List.Count);

   function Overflowed (List : Token_List) return Boolean is (List.Overflow);

   function Is_Success (R : Fold_Result) return Boolean is (R.Ok);

   function Error_Of (R : Fold_Result) return Fold_Error is
     (if R.Ok then No_Error else R.Err);

   function Value (R : Fold_Result) return String is (R.Text (1 .. R.Len));

end Smtplib.Internal.Codecs.Folding;
