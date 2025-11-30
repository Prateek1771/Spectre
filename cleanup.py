"""
cleanup.py - Automated Cleanup Script
Safely removes all deprecated and unused files from the project
"""
import os
import shutil
from pathlib import Path


def cleanup_project():
    """Remove all deprecated and unused files."""

    print("\n" + "="*80)
    print("🗑️  PROJECT CLEANUP UTILITY")
    print("="*80)
    print("\nThis will delete deprecated files that are no longer needed.")
    print("\n⚠️  WARNING: This cannot be undone!")
    print("\nFiles that will be deleted:")
    print("  - adk/ folder (deprecated chatbot integration)")
    print("  - tests/ folder (old test files)")
    print("  - 12 old markdown documentation files")
    print("  - 3 unused server files")
    print("  - 2 duplicate tool files")
    print("  - Total: ~25 files (~345 KB)")

    response = input("\n❓ Do you want to continue? (yes/no): ").strip().lower()

    if response not in ['yes', 'y']:
        print("\n❌ Cleanup cancelled. No files were deleted.")
        return

    print("\n🔄 Starting cleanup...\n")

    # Track deleted items
    deleted_count = 0
    failed = []

    # Get project root
    project_root = Path(__file__).parent

    # 1. Delete deprecated folders
    folders_to_delete = [
        'adk',
        'tests',
    ]

    for folder in folders_to_delete:
        folder_path = project_root / folder
        if folder_path.exists():
            try:
                shutil.rmtree(folder_path)
                print(f"✅ Deleted folder: {folder}/")
                deleted_count += 1
            except Exception as e:
                print(f"❌ Failed to delete {folder}/: {e}")
                failed.append(folder)

    # 2. Delete old markdown files
    markdown_to_delete = [
        'QUICKSTART.md',
        'FINAL_SUMMARY.md',
        'CODE_IMPROVEMENTS.md',
        'TEST_RESULTS.md',
        'GOOGLE_ADK_IMPROVEMENTS.md',
        'IMPLEMENTATION_SUMMARY.md',
        'QUICK_START_ADK.md',
        'COMPLETION_REPORT.md',
        'DOCUMENTATION_INDEX.md',
        'START_HERE.md',
        'DELETE_CHECKLIST.md',
        'FILES_SAFE_TO_DELETE.md',
    ]

    for md_file in markdown_to_delete:
        file_path = project_root / md_file
        if file_path.exists():
            try:
                file_path.unlink()
                print(f"✅ Deleted: {md_file}")
                deleted_count += 1
            except Exception as e:
                print(f"❌ Failed to delete {md_file}: {e}")
                failed.append(md_file)

    # 3. Delete unused server files
    server_files = [
        'api_server.py',
        'start_server.py',
        'run_tests.py',
    ]

    for server_file in server_files:
        file_path = project_root / server_file
        if file_path.exists():
            try:
                file_path.unlink()
                print(f"✅ Deleted: {server_file}")
                deleted_count += 1
            except Exception as e:
                print(f"❌ Failed to delete {server_file}: {e}")
                failed.append(server_file)

    # 4. Delete duplicate tool files
    tool_files = [
        'tools/ssl_analyzer_improved.py',
        'tools/gemini_enhanced_detection.py',
    ]

    for tool_file in tool_files:
        file_path = project_root / tool_file
        if file_path.exists():
            try:
                file_path.unlink()
                print(f"✅ Deleted: {tool_file}")
                deleted_count += 1
            except Exception as e:
                print(f"❌ Failed to delete {tool_file}: {e}")
                failed.append(tool_file)

    # 5. Optional: Delete HTML report generator
    print("\n" + "-"*80)
    print("📄 OPTIONAL: Delete HTML Report Generator")
    print("-"*80)
    print("\nThe scanner now uses PDF and DOCX reports.")
    print("You can delete the old HTML report generator if you don't need it.")

    response = input("\n❓ Delete utils/html_report_generator.py? (yes/no): ").strip().lower()

    if response in ['yes', 'y']:
        file_path = project_root / 'utils' / 'html_report_generator.py'
        if file_path.exists():
            try:
                file_path.unlink()
                print(f"✅ Deleted: utils/html_report_generator.py")
                deleted_count += 1
            except Exception as e:
                print(f"❌ Failed to delete html_report_generator.py: {e}")
                failed.append('utils/html_report_generator.py')

    # Summary
    print("\n" + "="*80)
    print("CLEANUP SUMMARY")
    print("="*80)
    print(f"\n✅ Successfully deleted: {deleted_count} items")

    if failed:
        print(f"❌ Failed to delete: {len(failed)} items")
        for item in failed:
            print(f"   - {item}")

    print("\n🎉 Cleanup complete!")
    print("\n📁 Your project is now cleaner and more organized.")
    print("\n✅ Verify the scanner still works:")
    print("   python main.py")
    print("\n" + "="*80 + "\n")


if __name__ == "__main__":
    try:
        cleanup_project()
    except KeyboardInterrupt:
        print("\n\n❌ Cleanup cancelled by user.\n")
    except Exception as e:
        print(f"\n\n❌ Unexpected error: {e}\n")
        import traceback
        traceback.print_exc()
