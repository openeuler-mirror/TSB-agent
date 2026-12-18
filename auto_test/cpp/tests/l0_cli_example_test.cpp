#include "fixture.h"

using ArtifactCliExampleTest = ArtifactFixture;

TEST_F(ArtifactCliExampleTest, VersionPrintsProductNameAndVersion)
{
    const auto result = cli({"--version"});
    ASSERT_EQ(result.code, 0) << result;

    const auto output = lines(result.out);
    ASSERT_EQ(output.size(), 1u) << result;
    const std::string marker = " version: ";
    const auto separator = output.front().rfind(marker);
    ASSERT_NE(separator, std::string::npos) << result;
    EXPECT_EQ(fs::path(output.front().substr(0, separator)).filename(), "virtrust-sh") << result;
    EXPECT_GT(output.front().size(), separator + marker.size()) << result;
}
