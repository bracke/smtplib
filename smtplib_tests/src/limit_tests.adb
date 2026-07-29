with AUnit.Assertions; use AUnit.Assertions;
with AUnit.Test_Caller;

with Smtplib.Errors;
with Smtplib.Limits;

package body Limit_Tests is

   use Smtplib.Limits;

   --  Positivity test over an unconstrained integer, so the check is a genuine
   --  run-time comparison rather than a statically-known condition.
   function Is_Positive (V : Long_Long_Integer) return Boolean is
     (V > 0);

   --  Whether every field of a limit set is strictly positive.
   function All_Positive (L : Resource_Limits) return Boolean is
     (Is_Positive (Long_Long_Integer (L.Max_Dns_Results))
      and then Is_Positive (Long_Long_Integer (L.Max_Total_Connection_Attempts))
      and then
        Is_Positive (Long_Long_Integer (L.Max_Parallel_Connection_Attempts))
      and then Is_Positive (Long_Long_Integer (L.Max_Reply_Line_Length))
      and then Is_Positive (Long_Long_Integer (L.Max_Reply_Line_Count))
      and then Is_Positive (Long_Long_Integer (L.Max_Total_Reply_Size))
      and then Is_Positive (Long_Long_Integer (L.Max_Capability_Count))
      and then Is_Positive (Long_Long_Integer (L.Max_Capability_Line_Size))
      and then Is_Positive (Long_Long_Integer (L.Max_Auth_Challenge_Count))
      and then Is_Positive (Long_Long_Integer (L.Max_Auth_Challenge_Size))
      and then Is_Positive (Long_Long_Integer (L.Max_Auth_Response_Size))
      and then Is_Positive (Long_Long_Integer (L.Max_Recipients))
      and then Is_Positive (Long_Long_Integer (L.Max_Pipelined_Commands))
      and then Is_Positive (Long_Long_Integer (L.Max_Pipelined_Command_Bytes))
      and then Is_Positive (Long_Long_Integer (L.Max_Smtp_Command_Length))
      and then Is_Positive (Long_Long_Integer (L.Max_Header_Count))
      and then Is_Positive (Long_Long_Integer (L.Max_Header_Name_Length))
      and then Is_Positive (Long_Long_Integer (L.Max_Semantic_Header_Length))
      and then Is_Positive (Long_Long_Integer (L.Max_Serialized_Header_Size))
      and then Is_Positive (Long_Long_Integer (L.Max_Mime_Depth))
      and then Is_Positive (Long_Long_Integer (L.Max_Total_Mime_Parts))
      and then Is_Positive (Long_Long_Integer (L.Max_Multipart_Children))
      and then Is_Positive (Long_Long_Integer (L.Max_Attachments))
      and then Is_Positive (Long_Long_Integer (L.Max_Parameters_Per_Field))
      and then Is_Positive (Long_Long_Integer (L.Max_Message_Size))
      and then Is_Positive (Long_Long_Integer (L.Max_Individual_Part_Size))
      and then Is_Positive (Long_Long_Integer (L.Max_In_Memory_Spool_Size))
      and then Is_Positive (Long_Long_Integer (L.Max_Total_Spool_Size))
      and then Is_Positive (Long_Long_Integer (L.Max_Spool_File_Count))
      and then Is_Positive (Long_Long_Integer (L.Max_Retry_Attempts))
      and then Is_Positive (Long_Long_Integer (L.Max_Pool_Sessions_Total))
      and then Is_Positive (Long_Long_Integer (L.Max_Pool_Sessions_Per_Key))
      and then Is_Positive (Long_Long_Integer (L.Max_Async_Queue_Length))
      and then Is_Positive (Long_Long_Integer (L.Max_Diagnostic_Events))
      and then Is_Positive (Long_Long_Integer (L.Max_Diagnostic_Text_Length))
      and then Is_Positive (Long_Long_Integer (L.Max_Causal_Error_Depth)));

   --  Assert that a profile validates and that every field is non-zero.
   procedure Check_Profile (L : Resource_Limits; Label : String) is
      R : constant Validation_Results.Result := Validate (L);
   begin
      Assert (Validation_Results.Is_Success (R), Label & " validates");
      Assert (All_Positive (L), Label & " has every field non-zero");
   end Check_Profile;

   --  Assert that a mutated profile is rejected with the expected message key.
   procedure Check_Rejection
     (L : Resource_Limits; Expected_Key : String; Label : String)
   is
      R : constant Validation_Results.Result := Validate (L);
   begin
      Assert (Validation_Results.Is_Failure (R), Label & " is rejected");
      Assert
        (Smtplib.Errors.Message_Key (Validation_Results.Error (R))
           = Expected_Key,
         Label & " reports the expected key");
   end Check_Rejection;

   --  LIMIT-PROFILE-001: the conservative profile validates.
   procedure Test_Conservative (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Check_Profile (Conservative_Defaults, "conservative");
   end Test_Conservative;

   --  LIMIT-PROFILE-002: the normal-submission profile validates.
   procedure Test_Normal (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Check_Profile (Normal_Submission_Defaults, "normal");
   end Test_Normal;

   --  LIMIT-PROFILE-003: the high-volume profile validates.
   procedure Test_High_Volume (T : in out Fixture) is
      pragma Unreferenced (T);
   begin
      Check_Profile (High_Volume_Defaults, "high volume");
   end Test_High_Volume;

   --  LIMIT-REJECT-001: in-memory spool larger than the total spool is
   --  rejected.
   procedure Test_Reject_Spool (T : in out Fixture) is
      pragma Unreferenced (T);
      L : Resource_Limits := Normal_Submission_Defaults;
   begin
      L.Max_In_Memory_Spool_Size := L.Max_Total_Spool_Size + 1;
      Check_Rejection
        (L, "smtplib.configuration.spool-memory-exceeds-total", "spool");
   end Test_Reject_Spool;

   --  LIMIT-REJECT-002: per-key sessions exceeding the pool total is rejected.
   procedure Test_Reject_Sessions (T : in out Fixture) is
      pragma Unreferenced (T);
      L : Resource_Limits := Normal_Submission_Defaults;
   begin
      L.Max_Pool_Sessions_Per_Key := L.Max_Pool_Sessions_Total + 1;
      Check_Rejection
        (L, "smtplib.configuration.sessions-per-key-exceeds-total", "sessions");
   end Test_Reject_Sessions;

   --  LIMIT-REJECT-003: parallel attempts exceeding total attempts is rejected.
   procedure Test_Reject_Attempts (T : in out Fixture) is
      pragma Unreferenced (T);
      L : Resource_Limits := Normal_Submission_Defaults;
   begin
      L.Max_Parallel_Connection_Attempts :=
        L.Max_Total_Connection_Attempts + 1;
      Check_Rejection
        (L, "smtplib.configuration.parallel-exceeds-total-attempts", "attempts");
   end Test_Reject_Attempts;

   --  LIMIT-REJECT-004: a reply-line bound larger than the total reply bound is
   --  rejected.
   procedure Test_Reject_Reply (T : in out Fixture) is
      pragma Unreferenced (T);
      L : Resource_Limits := Normal_Submission_Defaults;
   begin
      L.Max_Total_Reply_Size := L.Max_Reply_Line_Length - 1;
      Check_Rejection
        (L, "smtplib.configuration.reply-line-exceeds-total", "reply size");
   end Test_Reject_Reply;

   --  LIMIT-REJECT-005: an unusably small SMTP command length is rejected.
   procedure Test_Reject_Small_Command (T : in out Fixture) is
      pragma Unreferenced (T);
      L : Resource_Limits := Normal_Submission_Defaults;
   begin
      L.Max_Smtp_Command_Length := 64;
      Check_Rejection
        (L, "smtplib.configuration.command-length-too-small", "small command");
   end Test_Reject_Small_Command;

   package Caller is new AUnit.Test_Caller (Fixture);

   procedure Add_Tests (Suite : AUnit.Test_Suites.Access_Test_Suite) is
   begin
      Suite.Add_Test
        (Caller.Create
           ("LIMIT-PROFILE-001: conservative", Test_Conservative'Access));
      Suite.Add_Test
        (Caller.Create ("LIMIT-PROFILE-002: normal", Test_Normal'Access));
      Suite.Add_Test
        (Caller.Create
           ("LIMIT-PROFILE-003: high volume", Test_High_Volume'Access));
      Suite.Add_Test
        (Caller.Create
           ("LIMIT-REJECT-001: memory spool > total", Test_Reject_Spool'Access));
      Suite.Add_Test
        (Caller.Create
           ("LIMIT-REJECT-002: sessions per key > total",
            Test_Reject_Sessions'Access));
      Suite.Add_Test
        (Caller.Create
           ("LIMIT-REJECT-003: parallel > total attempts",
            Test_Reject_Attempts'Access));
      Suite.Add_Test
        (Caller.Create
           ("LIMIT-REJECT-004: reply line > total reply",
            Test_Reject_Reply'Access));
      Suite.Add_Test
        (Caller.Create
           ("LIMIT-REJECT-005: unusably small command",
            Test_Reject_Small_Command'Access));
   end Add_Tests;

end Limit_Tests;
