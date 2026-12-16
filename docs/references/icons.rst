.. _Authorization Icon Set:

Authorization Icon Set
######################

The ``icon`` field of permission categories, permissions, roles, and role extensions in the :ref:`Authorization Schema Reference` accepts only the identifiers listed on this page (:doc:`ADR 0039 </decisions/0039-authz-icon-set>`). The set is part of the extension API, so schema files from applications, plugins, and site operators use the same identifiers as the built-in files. Validation rejects any other value.

``openedx-authz`` owns these identifiers, and they do not depend on an icon library. The API returns the identifier as written, and each client decides which icon to draw for it. A client that has no icon for an identifier shows a default icon.

Each table lists what an identifier represents in the authorization framework, and an example of the icon that ``@openedx/paragon/icons`` provides for it. The example is a reference for client implementations, which can draw a different icon.

The same values are available in Python as ``openedx_authz.constants.icons.AUTHZ_ICONS``.

.. contents:: Contents
   :depth: 1
   :local:

Roles and permissions
*********************

.. list-table::
   :header-rows: 1
   :widths: 30 45 25

   * - Identifier
     - Represents
     - Paragon example
   * - ``institution``
     - An organization, covering all of its courses and libraries
     - ``AccountBalance``
   * - ``person``
     - A single user
     - ``Person``
   * - ``place``
     - A location or scope filter
     - ``LocationOn``
   * - ``add``
     - Permission to create or add something, such as a role assignment
     - ``Plus``
   * - ``school``
     - A course or a set of courses
     - ``School``
   * - ``language``
     - All organizations (global)
     - ``Language``
   * - ``library_books``
     - A library, or library updates in a course
     - ``LibraryBooks``
   * - ``collections_bookmark``
     - A library as a collection of content
     - ``CollectionsBookmark``
   * - ``remove_red_eye``
     - Read-only access to view something
     - ``RemoveRedEye``
   * - ``book_open``
     - Courses and course content
     - ``BookOpen``
   * - ``edit_outline``
     - Permission to edit or change something
     - ``EditOutline``
   * - ``edit``
     - Permission to edit, in a stronger variant than ``edit_outline``
     - ``Edit``
   * - ``download_done``
     - Permission to publish or finalize content
     - ``DownloadDone``
   * - ``checklist``
     - Checklists and completion requirements
     - ``Checklist``
   * - ``spinner``
     - Processing or in-progress operations
     - ``SpinnerIcon``
   * - ``settings``
     - Permission to manage or configure something
     - ``Settings``
   * - ``description``
     - Documents and details
     - ``Description``
   * - ``folder``
     - Files and file collections
     - ``Folder``
   * - ``delete``
     - Permission to delete something
     - ``Delete``
   * - ``calendar``
     - Dates and schedules
     - ``Calendar``
   * - ``event``
     - A single date or deadline, such as an extension
     - ``Event``
   * - ``award``
     - Grading and certificates
     - ``Award``
   * - ``people``
     - Several users or a team
     - ``People``
   * - ``group``
     - A single group, such as a team
     - ``Group``
   * - ``tag``
     - Tags and taxonomies
     - ``LocalOffer``
   * - ``verified``
     - Verified or approved items
     - ``Verified``
   * - ``download``
     - Permission to download
     - ``Download``
   * - ``arrow_downward``
     - Permission to import
     - ``ArrowDownward``
   * - ``arrow_upward``
     - Permission to export
     - ``ArrowUpward``
   * - ``draw_shapes``
     - Legacy role permissions
     - ``DrawShapes``
   * - ``program``
     - Programs
     - ``Program``
   * - ``text_snippet``
     - Text content
     - ``TextSnippet``
   * - ``auto_awesome_mosaic``
     - Grouped content or blocks
     - ``AutoAwesomeMosaic``

Navigation
**********

.. list-table::
   :header-rows: 1
   :widths: 30 45 25

   * - Identifier
     - Represents
     - Paragon example
   * - ``arrow_back``
     - Return to a previous step
     - ``ArrowBack``
   * - ``arrow_forward``
     - Continue to a next step
     - ``ArrowForward``
   * - ``chevron_left``
     - Previous page or collapsed side panel
     - ``ChevronLeft``
   * - ``chevron_right``
     - Next page or navigable item
     - ``ChevronRight``
   * - ``expand_more``
     - Expandable section
     - ``ExpandMore``
   * - ``expand_less``
     - Collapsible section
     - ``ExpandLess``
   * - ``arrow_drop_down``
     - Drop-down selection
     - ``ArrowDropDown``
   * - ``home``
     - The home or dashboard area
     - ``Home``
   * - ``menu``
     - A menu of options
     - ``MenuIcon``
   * - ``more_vert``
     - More actions on an item
     - ``MoreVert``
   * - ``more_horiz``
     - More secondary actions
     - ``MoreHoriz``
   * - ``open_in_new``
     - An external resource
     - ``OpenInNew``
   * - ``close``
     - Dismiss or close
     - ``Close``
   * - ``drag_indicator``
     - Reordering
     - ``DragIndicator``
   * - ``logout``
     - Signing out
     - ``Logout``
   * - ``arrow_drop_up``
     - Ascending order or an open drop-down
     - ``ArrowDropUp``
   * - ``unfold_more``
     - Sortable without an order applied
     - ``UnfoldMore``
   * - ``first_page``
     - The first page
     - ``FirstPage``
   * - ``last_page``
     - The last page
     - ``LastPage``
   * - ``fullscreen``
     - Full-screen view
     - ``Fullscreen``
   * - ``fullscreen_exit``
     - Leaving full-screen view
     - ``FullscreenExit``
   * - ``login``
     - Signing in
     - ``Login``

Actions
*******

.. list-table::
   :header-rows: 1
   :widths: 30 45 25

   * - Identifier
     - Represents
     - Paragon example
   * - ``add_circle_outline``
     - Permission to add an item, in a lighter variant
     - ``AddCircleOutline``
   * - ``remove``
     - Permission to remove something
     - ``Remove``
   * - ``delete_outline``
     - Permission to delete, in a lighter variant
     - ``DeleteOutline``
   * - ``content_copy``
     - Permission to copy or duplicate something
     - ``ContentCopy``
   * - ``save``
     - Permission to save changes
     - ``Save``
   * - ``search``
     - Permission to search or discover items
     - ``Search``
   * - ``check``
     - A confirmed or completed item
     - ``Check``
   * - ``refresh``
     - Reloading or retrying
     - ``Refresh``
   * - ``link``
     - Links to resources
     - ``Link``
   * - ``upload``
     - Permission to upload
     - ``Upload``
   * - ``filter_list``
     - Filtering items
     - ``FilterList``
   * - ``sort``
     - Ordering items
     - ``Sort``
   * - ``publish``
     - Permission to publish content
     - ``Publish``
   * - ``visibility``
     - Items that are visible
     - ``Visibility``
   * - ``visibility_off``
     - Items that are hidden
     - ``VisibilityOff``
   * - ``add_circle``
     - Permission to add an item, in a prominent variant
     - ``AddCircle``
   * - ``remove_circle_outline``
     - Permission to remove an item from a list or assignment
     - ``RemoveCircleOutline``
   * - ``undo``
     - Reverting a change
     - ``Undo``
   * - ``redo``
     - Reapplying a change
     - ``Redo``
   * - ``share``
     - Permission to share something
     - ``Share``
   * - ``tune``
     - Advanced settings
     - ``Tune``
   * - ``print``
     - Permission to print
     - ``Print``
   * - ``send``
     - Permission to send messages or invitations
     - ``Send``
   * - ``archive``
     - Archived items
     - ``Archive``
   * - ``block``
     - Blocked or denied access
     - ``Block``

Status & feedback
*****************

.. list-table::
   :header-rows: 1
   :widths: 30 45 25

   * - Identifier
     - Represents
     - Paragon example
   * - ``info``
     - Informational status
     - ``Info``
   * - ``info_outline``
     - Informational status, in a lighter variant
     - ``InfoOutline``
   * - ``warning``
     - A warning status
     - ``Warning``
   * - ``error``
     - An error status
     - ``Error``
   * - ``error_outline``
     - An error status, in a lighter variant
     - ``ErrorOutline``
   * - ``check_circle``
     - A successful or active status
     - ``CheckCircle``
   * - ``cancel``
     - A failed or rejected status
     - ``Cancel``
   * - ``help_outline``
     - Help or support
     - ``HelpOutline``
   * - ``access_time``
     - Durations and time of day
     - ``AccessTime``
   * - ``check_circle_outline``
     - A completed status, in a lighter variant
     - ``CheckCircleOutline``
   * - ``help``
     - Help, in a prominent variant
     - ``Help``
   * - ``pending``
     - A pending status
     - ``Pending``
   * - ``hourglass_empty``
     - Waiting or background processing
     - ``HourglassEmpty``
   * - ``sync``
     - Synchronization with another system, such as library updates
     - ``Sync``
   * - ``schedule``
     - A scheduled or future date
     - ``Schedule``
   * - ``alarm``
     - Reminders and deadlines
     - ``Alarm``

Users & access
**************

.. list-table::
   :header-rows: 1
   :widths: 30 45 25

   * - Identifier
     - Represents
     - Paragon example
   * - ``account_circle``
     - A user account
     - ``AccountCircle``
   * - ``person_add``
     - Adding a user, such as enrolling a learner
     - ``PersonAdd``
   * - ``person_remove``
     - Removing a user from a role, team, or course
     - ``PersonRemove``
   * - ``groups``
     - Several groups, such as cohorts or learner groups
     - ``Groups``
   * - ``manage_accounts``
     - Managing users and their permissions
     - ``ManageAccounts``
   * - ``admin_panel_settings``
     - Administration roles
     - ``AdminPanelSettings``
   * - ``lock``
     - Restricted or locked access
     - ``Lock``
   * - ``lock_open``
     - Unlocked access or access granted
     - ``LockOpen``
   * - ``email``
     - Email and invitations
     - ``Email``
   * - ``supervisor_account``
     - Staff and supervisory roles
     - ``SupervisorAccount``
   * - ``security``
     - Security and access policies
     - ``Security``
   * - ``verified_user``
     - A verified user or identity
     - ``VerifiedUser``
   * - ``key``
     - Credentials and permissions
     - ``Key``

Learning & content
******************

.. list-table::
   :header-rows: 1
   :widths: 30 45 25

   * - Identifier
     - Represents
     - Paragon example
   * - ``assignment``
     - Assignments, problems, and assessments
     - ``Assignment``
   * - ``quiz``
     - Exams and quizzes
     - ``Quiz``
   * - ``grading``
     - Grades and grading tools
     - ``Grading``
   * - ``assessment``
     - Reports and analytics
     - ``Assessment``
   * - ``article``
     - Pages and text content
     - ``Article``
   * - ``videocam``
     - Video content
     - ``Videocam``
   * - ``play_circle``
     - Playing media or starting a lesson
     - ``PlayCircle``
   * - ``forum``
     - Discussions and forums
     - ``Forum``
   * - ``extension``
     - XBlocks, plugins, and integrations
     - ``Extension``
   * - ``workspace_premium``
     - Certificates and credentials
     - ``WorkspacePremium``
   * - ``lms_book``
     - A reading unit in the course outline
     - ``LmsBook``
   * - ``lms_videocam``
     - A video unit in the course outline
     - ``LmsVideocam``
   * - ``lms_edit_square``
     - A problem unit in the course outline
     - ``LmsEditSquare``
   * - ``lms_completion_solid``
     - A completed unit in the course outline
     - ``LmsCompletionSolid``
   * - ``auto_stories``
     - Readings and study material
     - ``AutoStories``
   * - ``book``
     - Textbooks
     - ``Book``
   * - ``play_arrow``
     - Playing or resuming content
     - ``PlayArrow``
   * - ``pause``
     - Pausing content
     - ``Pause``
   * - ``question_answer``
     - Questions and answers
     - ``QuestionAnswer``
   * - ``comment``
     - Comments
     - ``Comment``
   * - ``notes``
     - Notes, annotations, and content items
     - ``Notes``
   * - ``code``
     - Code or raw HTML content
     - ``Code``
   * - ``translate``
     - Translations and transcripts
     - ``Translate``
   * - ``accessibility``
     - Accessibility options
     - ``Accessibility``

Files & data
************

.. list-table::
   :header-rows: 1
   :widths: 30 45 25

   * - Identifier
     - Represents
     - Paragon example
   * - ``insert_drive_file``
     - A generic file or asset
     - ``InsertDriveFile``
   * - ``upload_file``
     - Permission to upload a file, such as a course import
     - ``UploadFile``
   * - ``attach_file``
     - Attaching a file
     - ``AttachFile``
   * - ``image``
     - Images
     - ``ImageIcon``
   * - ``bar_chart``
     - Charts and statistics
     - ``BarChart``
   * - ``folder_open``
     - An open folder or file browser
     - ``FolderOpen``
   * - ``attachment``
     - An attached file, similar to ``attach_file``
     - ``Attachment``
   * - ``picture_as_pdf``
     - PDF documents
     - ``PictureAsPdf``
   * - ``trending_up``
     - Progress or rising metrics
     - ``TrendingUp``
   * - ``insights``
     - Analytics
     - ``Insights``

Views & layout
**************

.. list-table::
   :header-rows: 1
   :widths: 30 45 25

   * - Identifier
     - Represents
     - Paragon example
   * - ``dashboard``
     - A dashboard or main panel
     - ``Dashboard``
   * - ``grid_view``
     - A grid view of items
     - ``GridView``
   * - ``view_list``
     - A list view of items
     - ``ViewList``
   * - ``list``
     - Lists or an index
     - ``List``

Communication
*************

.. list-table::
   :header-rows: 1
   :widths: 30 45 25

   * - Identifier
     - Represents
     - Paragon example
   * - ``notifications``
     - Notifications
     - ``Notifications``
   * - ``notifications_off``
     - Notifications turned off
     - ``NotificationsOff``
   * - ``announcement``
     - Course announcements and updates
     - ``Announcement``

General
*******

.. list-table::
   :header-rows: 1
   :widths: 30 45 25

   * - Identifier
     - Represents
     - Paragon example
   * - ``star``
     - Favorites (active)
     - ``Star``
   * - ``star_border``
     - Favorites (inactive)
     - ``StarBorder``
   * - ``bookmark``
     - Bookmarks (active)
     - ``Bookmark``
   * - ``bookmark_border``
     - Bookmarks (inactive)
     - ``BookmarkBorder``
   * - ``public``
     - Public or open content
     - ``Public``
   * - ``bolt``
     - Quick actions and automations
     - ``Bolt``
   * - ``lightbulb``
     - Tips and suggestions
     - ``Lightbulb``

Changing the set
****************

To add an identifier, add it to ``openedx_authz/constants/icons.py`` and to this page, then ask the admin console to map it to an icon. Removing or renaming an identifier breaks schema files that use it, so it is a breaking change to the extension API.
