with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;
with Ada.Strings.Unbounded; use Ada.Strings.Unbounded;
with Ada.Strings.Fixed;

with Smtplib.Internal.Codecs.Folding;

package body Folding_Tests is

   package F renames Smtplib.Internal.Codecs.Folding;
   use type F.Fold_Error;

   CR : constant Character := Character'Val (13);
   LF : constant Character := Character'Val (10);

   --  Reverse folding: a CRLF followed by a single space becomes one space.
   function Unfold (S : String) return String is
      Acc : Unbounded_String;
      I   : Integer := S'First;
   begin
      while I <= S'Last loop
         if I + 2 <= S'Last and then S (I) = CR and then S (I + 1) = LF
           and then S (I + 2) = ' '
         then
            Append (Acc, ' ');
            I := I + 3;
         else
            Append (Acc, S (I));
            I := I + 1;
         end if;
      end loop;
      return To_String (Acc);
   end Unfold;

   --  A token list of Count identical words.
   function Words (Word : String; Count : Natural) return F.Token_List is
      L : F.Token_List := F.Empty_Token_List;
   begin
      for I in 1 .. Count loop
         L := F.Add (L, Word);
      end loop;
      return L;
   end Words;

   --  MIME-FOLD-001: a short field is emitted on one line, unfolded.
   procedure Test_No_Fold (T : in out Fixture) is
      pragma Unreferenced (T);
      L : constant F.Token_List := F.Add (F.Add (F.Empty_Token_List, "Hello"), "world");
      R : constant F.Fold_Result := F.Fold ("Subject", L);
   begin
      Assert (F.Is_Success (R), "short field folds");
      Assert (F.Value (R) = "Subject: Hello world", "one line, single spaces");
   end Test_No_Fold;

   --  MIME-FOLD-002: a long field folds at the soft limit; unfolding restores
   --  the single-line form and no line exceeds 78.
   procedure Test_Soft_Fold (T : in out Fixture) is
      pragma Unreferenced (T);
      R        : constant F.Fold_Result := F.Fold ("To", Words ("alice", 40));
      Expected : Unbounded_String := To_Unbounded_String ("To:");
   begin
      for I in 1 .. 40 loop
         Append (Expected, " alice");
      end loop;
      Assert (F.Is_Success (R), "long field folds");
      Assert (F.Longest_Line (F.Value (R)) <= F.Default_Soft_Limit,
              "no line exceeds the soft limit");
      Assert (Ada.Strings.Fixed.Index (F.Value (R), CR & LF) > 0,
              "output actually folds");
      Assert (Unfold (F.Value (R)) = To_String (Expected),
              "unfolding restores the single-line field");
   end Test_Soft_Fold;

   --  MIME-FOLD-003: within the hard limit, folding succeeds and stays bounded.
   procedure Test_Hard_Bound (T : in out Fixture) is
      pragma Unreferenced (T);
      R : constant F.Fold_Result := F.Fold ("References", Words ("<id@host>", 60));
   begin
      Assert (F.Is_Success (R), "folds within hard limit");
      Assert (F.Longest_Line (F.Value (R)) <= F.Hard_Limit_Max,
              "no line exceeds 998 octets");
   end Test_Hard_Bound;

   --  MIME-FOLD-004: an unbreakable over-length token fails, not folds.
   procedure Test_Unbreakable (T : in out Fixture) is
      pragma Unreferenced (T);
      Big : constant String (1 .. 30) := [others => 'x'];
      R   : constant F.Fold_Result :=
        F.Fold ("X", F.Add (F.Empty_Token_List, Big),
                Soft_Limit => 5, Hard_Limit => 10);
   begin
      Assert (not F.Is_Success (R), "over-length token is not folded");
      Assert (F.Error_Of (R) = F.Unbreakable_Token, "reports Unbreakable_Token");
   end Test_Unbreakable;

   --  MIME-FOLD-005: invalid field names are rejected; folding is deterministic.
   procedure Test_Invalid_And_Deterministic (T : in out Fixture) is
      pragma Unreferenced (T);
      R_Empty : constant F.Fold_Result := F.Fold ("", Words ("a", 1));
      R_Colon : constant F.Fold_Result := F.Fold ("Bad:Name", Words ("a", 1));
      R1      : constant F.Fold_Result := F.Fold ("To", Words ("alice", 40));
      R2      : constant F.Fold_Result := F.Fold ("To", Words ("alice", 40));
   begin
      Assert (F.Error_Of (R_Empty) = F.Field_Name_Invalid, "empty name rejected");
      Assert (F.Error_Of (R_Colon) = F.Field_Name_Invalid, "name with colon rejected");
      Assert (F.Is_Success (R1) and then F.Is_Success (R2), "both fold");
      Assert (F.Value (R1) = F.Value (R2), "same input -> same folding");
   end Test_Invalid_And_Deterministic;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create ("MIME-FOLD-001: no fold needed", Test_No_Fold'Access));
      Suite.Add_Test
        (Caller.Create ("MIME-FOLD-002: soft-limit folding", Test_Soft_Fold'Access));
      Suite.Add_Test
        (Caller.Create ("MIME-FOLD-003: hard-limit bound", Test_Hard_Bound'Access));
      Suite.Add_Test
        (Caller.Create ("MIME-FOLD-004: unbreakable token fails",
         Test_Unbreakable'Access));
      Suite.Add_Test
        (Caller.Create ("MIME-FOLD-005: invalid name + determinism",
         Test_Invalid_And_Deterministic'Access));
   end Add_Tests;

end Folding_Tests;
