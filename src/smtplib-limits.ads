--  Smtplib.Limits -- immutable, validated resource limits (section 9).
--
--  Every externally driven quantity in the library is bounded by a field of the
--  Resource_Limits record (invariant CORE-003). The value type starts at one,
--  so no field can ever be zero: a profile cannot disable a limit by
--  construction. Three named profiles supply sane starting points, and Validate
--  rejects the inconsistent relationships the spec calls out.
--
--  Resource_Limits is a plain value record: it is built once (from a profile or
--  by copy-and-adjust) and thereafter read, never mutated in place.
with Smtplib.Results;

package Smtplib.Limits is

   pragma Preelaborate;

   --  A single limit value. The domain starts at one, so no limit can be zero
   --  and thus no profile can silently disable a bound.
   type Limit_Value is range 1 .. Long_Long_Integer'Last;

   --  The complete set of resource limits. Each field caps one externally
   --  driven quantity; see the spec's section 9 for the rationale of each.
   type Resource_Limits is record
      Max_Dns_Results                  : Limit_Value;
      Max_Total_Connection_Attempts    : Limit_Value;
      Max_Parallel_Connection_Attempts : Limit_Value;
      Max_Reply_Line_Length            : Limit_Value;
      Max_Reply_Line_Count             : Limit_Value;
      Max_Total_Reply_Size             : Limit_Value;
      Max_Capability_Count             : Limit_Value;
      Max_Capability_Line_Size         : Limit_Value;
      Max_Auth_Challenge_Count         : Limit_Value;
      Max_Auth_Challenge_Size          : Limit_Value;
      Max_Auth_Response_Size           : Limit_Value;
      Max_Recipients                   : Limit_Value;
      Max_Pipelined_Commands           : Limit_Value;
      Max_Pipelined_Command_Bytes      : Limit_Value;
      Max_Smtp_Command_Length          : Limit_Value;
      Max_Header_Count                 : Limit_Value;
      Max_Header_Name_Length           : Limit_Value;
      Max_Semantic_Header_Length       : Limit_Value;
      Max_Serialized_Header_Size       : Limit_Value;
      Max_Mime_Depth                   : Limit_Value;
      Max_Total_Mime_Parts             : Limit_Value;
      Max_Multipart_Children           : Limit_Value;
      Max_Attachments                  : Limit_Value;
      Max_Parameters_Per_Field         : Limit_Value;
      Max_Message_Size                 : Limit_Value;
      Max_Individual_Part_Size         : Limit_Value;
      Max_In_Memory_Spool_Size         : Limit_Value;
      Max_Total_Spool_Size             : Limit_Value;
      Max_Spool_File_Count             : Limit_Value;
      Max_Retry_Attempts               : Limit_Value;
      Max_Pool_Sessions_Total          : Limit_Value;
      Max_Pool_Sessions_Per_Key        : Limit_Value;
      Max_Async_Queue_Length           : Limit_Value;
      Max_Diagnostic_Events            : Limit_Value;
      Max_Diagnostic_Text_Length       : Limit_Value;
      Max_Causal_Error_Depth           : Limit_Value;
   end record;

   --  Conservative limits: tight bounds for constrained or untrusted contexts.
   --  @return A validated conservative profile.
   function Conservative_Defaults return Resource_Limits;

   --  Balanced limits for ordinary message submission.
   --  @return A validated normal-submission profile.
   function Normal_Submission_Defaults return Resource_Limits;

   --  Roomier limits for high-volume submission.
   --  @return A validated high-volume profile.
   function High_Volume_Defaults return Resource_Limits;

   --  The named result type for limit validation.
   package Validation_Results is
     new Smtplib.Results.Operation_Result (Success_Value => Resource_Limits);

   --  Validate a set of limits, rejecting inconsistent relationships:
   --  in-memory spool larger than total spool, per-key sessions exceeding the
   --  pool total, parallel attempts exceeding total attempts, a reply-line
   --  bound larger than the total reply bound, and protocol bounds so small
   --  they are unusable.
   --  @param Limits The limits to validate.
   --  @return A success carrying Limits, or a failure carrying the reason.
   function Validate (Limits : Resource_Limits) return Validation_Results.Result;

end Smtplib.Limits;
